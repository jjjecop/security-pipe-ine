from sqlalchemy.orm import Session

from models import Project, ScanJob, ScanRun, Finding, utc_now
from normalizer import (
    normalize_semgrep_finding,
    normalize_trivy_finding,
    normalize_trivy_container_finding,
    normalize_zap_finding,
)
from risk_scoring import normalize_severity, calculate_risk_score
from dependency_paths import image_package_location, load_npm_lock, npm_dependency_info, read_dockerfile
from code_context import RepoContext
from scanners.sast import run_semgrep_scan
from scanners.dependency import run_trivy_dependency_scan
from scanners.container import run_trivy_container_scan
from scanners.dast import run_zap_baseline_scan


SCAN_TYPES = ("sast", "dependency", "container", "dast")


def save_finding_with_dedup(session, scan_run_id, project_id, normalized):
    severity_normalized = normalize_severity(normalized["severity_native"])
    risk_score = calculate_risk_score(severity_normalized, normalized.get("cvss_score"))

    existing = (
        session.query(Finding)
        .filter(Finding.project_id == project_id)
        .filter(Finding.fingerprint == normalized["fingerprint"])
        .first()
    )

    if existing:
        existing.last_seen = utc_now()
        existing.status = "open"
        existing.location = normalized["location"]
        existing.severity_native = normalized["severity_native"]
        existing.severity_normalized = severity_normalized
        existing.cvss_score = normalized.get("cvss_score")
        existing.cwe_id = normalized["cwe_id"]
        existing.description = normalized["description"]
        existing.remediation = normalized.get("remediation")
        # ใช้ EPSS เดิมที่ดึงไว้ เพื่อไม่ให้ risk score ตกลงทุกครั้งที่สแกนใหม่
        existing.risk_score = calculate_risk_score(severity_normalized, existing.cvss_score, existing.epss_score)
        return "update"

    finding = Finding(
        scan_run_id=scan_run_id,
        project_id=project_id,
        fingerprint=normalized["fingerprint"],
        tool=normalized["tool"],
        tool_rule_id=normalized["tool_rule_id"],
        title=normalized["title"],
        description=normalized["description"],
        remediation=normalized.get("remediation"),
        severity_normalized=severity_normalized,
        severity_native=normalized["severity_native"],
        cvss_score=normalized.get("cvss_score"),
        risk_score=risk_score,
        cwe_id=normalized["cwe_id"],
        owasp_category=normalized["owasp_category"],
        confidence=normalized["confidence"],
        location_type=normalized["location_type"],
        location=normalized["location"],
    )
    session.add(finding)
    return "inserted"


def mark_missing_as_fixed(session, project_id, tool, seen_fingerprints) -> int:
    # finding ที่เคย open แต่สแกนรอบนี้ไม่เจอแล้ว ถือว่าแก้ไขแล้ว
    open_findings = (
        session.query(Finding)
        .filter(Finding.project_id == project_id)
        .filter(Finding.tool == tool)
        .filter(Finding.status == "open")
        .all()
    )
    fixed_count = 0
    for finding in open_findings:
        if finding.fingerprint not in seen_fingerprints:
            finding.status = "fixed"
            fixed_count += 1
    return fixed_count


def get_or_create_project(session, name, repo_path=None, target_url=None) -> Project:
    project = session.query(Project).filter(Project.name == name).first()

    if project is None:
        project = Project(name=name, repo_url=repo_path, target_url=target_url)
        session.add(project)
        print("สร้าง Project ใหม่:", name)
    else:
        if repo_path:
            project.repo_url = repo_path
        if target_url:
            project.target_url = target_url
        print("ใช้ Project เดิม id:", project.id)

    session.commit()
    session.refresh(project)
    return project


def collect_semgrep(repo_path, ctx: RepoContext | None = None):
    result = run_semgrep_scan(repo_path)
    ctx = ctx or RepoContext(repo_path)
    normalized = []
    for raw in result.get("results", []):
        finding = normalize_semgrep_finding(raw, base_path=repo_path)
        code = finding["location"]["code"]
        # Semgrep แบบไม่ login ไม่ส่งโค้ดมาให้ จึงอ่านบรรทัดจริงจากไฟล์เอง
        snippet = ctx.snippet(code.get("file_path"), code.get("line_start"), code.get("line_end"))
        if snippet:
            code["snippet"] = snippet
        hints = ctx.hints()
        if hints:
            code["app_hints"] = hints
        normalized.append(finding)
    return normalized


def add_npm_info(detail: dict, lock: dict | None, name_key: str, ctx: RepoContext | None = None) -> None:
    # บอกว่าแพ็กเกจอยู่ใน package.json เอง หรือถูกไลบรารีตัวไหนดึงเข้ามา ใช้บอกว่าต้องแก้ที่ไหน
    if not (detail.get("purl") or "").startswith("pkg:npm/"):
        return
    name = detail.get(name_key)
    info = npm_dependency_info(lock, name, detail.get("installed_version")) if lock else None
    if info:
        detail["npm"] = info
    # โค้ดของแอปเรียกใช้ไลบรารีนี้ที่ไหน ถ้าถูกดึงมาผ่านไลบรารีอื่น ให้ดูตัวที่แอปเรียกใช้จริง (ตัวแรกของเส้นทาง)
    if ctx is not None:
        used = info["chain"][0] if info else name
        usage = ctx.usage(used)
        if usage is not None:
            detail["usage_of"] = used
            detail["usage"] = usage


def collect_trivy_dependency(repo_path, ctx: RepoContext | None = None):
    result = run_trivy_dependency_scan(repo_path)
    normalized = []
    if not result.get("Results"):
        # Trivy ไม่พบไฟล์รายการไลบรารี (เช่น package-lock.json) จึงไม่มีอะไรให้ตรวจ
        # ต้องบอกผู้ใช้ เพราะผล 0 รายการแบบนี้ไม่ได้แปลว่าไม่มีช่องโหว่
        print("[trivy-dep] คำเตือน: ไม่พบไฟล์รายการไลบรารีที่ Trivy อ่านได้ ผลการสแกนประเภทนี้จึงว่าง")
    lock = load_npm_lock(repo_path)
    for res in result.get("Results") or []:
        for raw in res.get("Vulnerabilities") or []:
            finding = normalize_trivy_finding(raw)
            add_npm_info(finding["location"]["dependency"], lock, "package_name", ctx)
            normalized.append(finding)
    return normalized


def collect_trivy_container(image, repo_path=None, ctx: RepoContext | None = None):
    result = run_trivy_container_scan(image)
    # ถ้าสั่งสแกนซอร์สโค้ดมาด้วย ใช้ Dockerfile และ package-lock.json ของโปรเจกต์นั้นบอกตำแหน่งที่ต้องแก้
    # ถือว่า image ถูก build จาก Dockerfile ในโฟลเดอร์ซอร์สโค้ด ซึ่งเป็นกรณีปกติ
    lock = load_npm_lock(repo_path)
    dockerfile = read_dockerfile(repo_path)
    normalized = []
    for res in result.get("Results") or []:
        for raw in res.get("Vulnerabilities") or []:
            finding = normalize_trivy_container_finding(raw, image)
            detail = finding["location"]["container_image"]
            if dockerfile:
                detail["dockerfile"] = dockerfile
            place = image_package_location(detail.get("pkg_path"))
            if place and not place["global_tool"]:
                add_npm_info(detail, lock, "os_package", ctx)
            normalized.append(finding)
    return normalized


def collect_zap(target_url, ctx: RepoContext | None = None):
    result = run_zap_baseline_scan(target_url)
    # ถ้าสั่งสแกนซอร์สโค้ดมาด้วย เก็บโครงสร้างของแอป (สร้าง app ที่ไหน ใช้ helmet หรือยัง)
    # ไว้บอกว่าต้องแก้ไฟล์ไหน บรรทัดไหน ถือว่าเว็บที่สแกนรันจากซอร์สโค้ดนั้น
    hints = ctx.hints() if ctx is not None else None
    normalized = []
    for site in result.get("site") or []:
        for alert in site.get("alerts") or []:
            for instance in alert.get("instances") or []:
                finding = normalize_zap_finding(alert, instance)
                if hints:
                    finding["location"]["http_endpoint"]["app_hints"] = hints
                normalized.append(finding)
    return normalized


def run_single_scan(session, scan_job, project, tool, collector) -> bool:
    scan_run = ScanRun(
        scan_job_id=scan_job.id,
        tool=tool,
        status="running",
        started_at=utc_now(),
    )
    session.add(scan_run)
    session.commit()
    session.refresh(scan_run)

    print(f"\n[{tool}] เริ่มสแกน (ScanRun id: {scan_run.id})")

    try:
        normalized_findings = collector()

        inserted_count = 0
        updated_count = 0
        seen_fingerprints = set()
        for normalized in normalized_findings:
            # fingerprint ซ้ำในรอบเดียวกัน (เช่น ZAP เจอ URL เดียวกันหลายรอบ) ให้นับครั้งเดียว
            if normalized["fingerprint"] in seen_fingerprints:
                continue
            seen_fingerprints.add(normalized["fingerprint"])

            result = save_finding_with_dedup(session, scan_run.id, project.id, normalized)
            if result == "inserted":
                inserted_count += 1
            else:
                updated_count += 1
            # flush เพื่อให้ query dedup รอบถัดไปเห็น finding ที่เพิ่ง add
            session.flush()

        fixed_count = mark_missing_as_fixed(session, project.id, tool, seen_fingerprints)

        scan_run.status = "completed"
        scan_run.finished_at = utc_now()
        session.commit()
        print(f"[{tool}] เพิ่มใหม่ {inserted_count} | อัปเดต {updated_count} | แก้ไขแล้ว {fixed_count}")
        return True

    except Exception as e:
        session.rollback()
        scan_run.status = "failed"
        scan_run.finished_at = utc_now()
        scan_run.error_message = str(e)[:4000]
        session.commit()
        print(f"[{tool}] ล้มเหลว: {e}")
        return False


def create_scan_job(session: Session, project: Project, scans: list[str], triggered_by: str = "manual") -> ScanJob:
    scan_job = ScanJob(
        project_id=project.id,
        requested_scans=scans,
        status="queued",
        triggered_by=triggered_by,
        created_at=utc_now(),
    )
    session.add(scan_job)
    session.commit()
    session.refresh(scan_job)
    print("สร้าง ScanJob id:", scan_job.id, "| สแกน:", ", ".join(scans))
    return scan_job


def execute_scan_job(session: Session, scan_job: ScanJob, project: Project, repo_path=None, image=None, target_url=None) -> str:
    # คืนสถานะสุดท้ายแต่ยังไม่บันทึก งานยังเป็น running จนกว่าผู้เรียกจะทำขั้นอื่นเสร็จ (เช่นสร้างรายงาน)
    scan_job.status = "running"
    session.commit()

    # อ่านโค้ดของโปรเจกต์ครั้งเดียว ใช้ร่วมกันทุกเครื่องมือ
    ctx = RepoContext(repo_path) if repo_path else None
    plan = {
        "sast": ("semgrep", lambda: collect_semgrep(repo_path, ctx)),
        "dependency": ("trivy-dep", lambda: collect_trivy_dependency(repo_path, ctx)),
        "container": ("trivy-container", lambda: collect_trivy_container(image, repo_path, ctx)),
        "dast": ("zap", lambda: collect_zap(target_url, ctx)),
    }

    results = []
    for scan_type in scan_job.requested_scans:
        tool, collector = plan[scan_type]
        results.append(run_single_scan(session, scan_job, project, tool, collector))

    if all(results):
        return "completed"
    if any(results):
        return "partial"
    return "failed"