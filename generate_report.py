import os
import re
import shutil
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from jinja2 import Environment, FileSystemLoader

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
# ผูกกับโฟลเดอร์ของโปรเจกต์ ไม่ใช่โฟลเดอร์ที่เปิดโปรแกรม รันจากที่ไหนรายงานก็ไปอยู่ที่เดียวกับที่ API อ่าน
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

# ชื่อช่องโหว่และ path มาจากโค้ดที่ถูกสแกน ซึ่งคนนอกเป็นคนเขียน จึงต้อง escape ทุกค่าเสมอ ไม่ขึ้นกับนามสกุลไฟล์
# Semgrep เตือนเพราะกฎนี้เขียนไว้สำหรับ Flask เราไม่ได้ใช้ Flask และเปิด autoescape แล้ว (มี test ใน test_report_escaping.py)
env = Environment(  # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
    loader=FileSystemLoader(TEMPLATES_DIR),
    autoescape=True,
)

from models import Finding, Project, CweOwaspMapping, Report

from apply_cwe_mapping import normalize_cwe_id

from collections import defaultdict

from db import engine
from dashboard_data import is_fixable, risk_level
from fix_advice import build_fix, merge_plans, short_text
from report_cards import build_card
from security_gate import SEVERITY_ORDER

LOCATION_TYPE_LABELS = {
    "code": "ช่องโหว่ในโค้ด (SAST)",
    "dependency": "ช่องโหว่ใน Library (Dependency)",
    "container_image": "ช่องโหว่ใน Container Image",
    "http_endpoint": "ช่องโหว่จากการทดสอบเว็บจริง (DAST)"
}


def extract_location_detail(location_type: str, location: dict) -> str:
    if location_type == "code":
        code = location.get("code", {})
        return f"ไฟล์: {code.get('file_path')} บรรทัด {code.get('line_start')}"
    if location_type == "dependency":
        dep = location.get("dependency", {})
        fixed = dep.get('fixed_version')
        fixed_text = f" (แก้ไขได้ที่เวอร์ชัน {fixed})" if fixed else " (ยังไม่มีเวอร์ชันที่แก้ไข)"
        return f"Package: {dep.get('package_name')} เวอร์ชัน {dep.get('installed_version')}{fixed_text}"
    if location_type == "container_image":
        img = location.get('container_image', {})
        fixed = img.get('fixed_version')
        fixed_text = f" (แก้ไขได้ที่เวอร์ชัน {fixed})" if fixed else ""
        return f"พบใน Docker image: {img.get('image_ref')} | Package: {img.get('os_package')} เวอร์ชั่น {img.get('installed_version')}{fixed_text}"
    if location_type == "http_endpoint":
        http = location.get("http_endpoint", {})
        evidence = http.get("attack_evidence")
        if evidence and len(evidence) > 200:
            evidence = evidence[:200] + "..."
        evidence_text = f" | หลักฐานที่พบ: {evidence}" if evidence else ""
        return f"URL: {http.get('url')} | Method: {http.get('method')}{evidence_text}"

    return "ไม่มีรายละเอียดเพิ่มเติม"

# ข้อความอธิบายสำหรับผู้อ่านที่ไม่ใช่สายความปลอดภัย ใช้คำเดียวกับหน้า Dashboard (frontend/src/explanations.ts)
SEVERITY_GUIDE = {
    "critical": ("วิกฤต", "โจมตีได้ง่ายและเสียหายรุนแรง เช่น ยึดระบบหรือขโมยข้อมูลทั้งหมด", "แก้ทันที"),
    "high": ("สูง", "เสียหายมากถ้าถูกโจมตี แต่อาจต้องมีเงื่อนไขบางอย่าง", "แก้โดยเร็ว"),
    "medium": ("ปานกลาง", "โจมตีได้ในบางสถานการณ์ หรือผลกระทบจำกัด", "วางแผนแก้"),
    "low": ("ต่ำ", "ผลกระทบน้อย มักเป็นการตั้งค่าที่ควรปรับให้รัดกุมขึ้น", "แก้เมื่อมีโอกาส"),
    "info": ("ข้อมูล", "ข้อสังเกตจากเครื่องมือ ไม่ใช่ช่องโหว่", "ไม่ต้องแก้"),
}

RISK_SUMMARY = {
    "critical": ("ความเสี่ยงระดับวิกฤต", "ควรแก้ช่องโหว่ระดับวิกฤตให้หมดก่อนนำระบบขึ้นใช้งานจริง"),
    "high": ("ความเสี่ยงระดับสูง", "ควรแก้ช่องโหว่ระดับสูงโดยเร็ว"),
    "medium": ("ความเสี่ยงระดับปานกลาง", "ไม่มีเรื่องเร่งด่วน ควรวางแผนแก้ช่องโหว่ระดับปานกลาง"),
    "low": ("ความเสี่ยงระดับต่ำ", "เหลือเฉพาะช่องโหว่ระดับต่ำ แก้เมื่อมีโอกาส"),
    "none": ("ไม่พบช่องโหว่ที่ต้องแก้", "เครื่องมือตรวจไม่พบช่องโหว่ที่เปิดอยู่ ผลนี้ไม่ได้รับประกันว่าระบบปลอดภัยทั้งหมด"),
}

TOOL_GUIDE = {
    "semgrep": ("ซอร์สโค้ด", "ตรวจโค้ดที่ทีมเขียนเอง หารูปแบบที่ไม่ปลอดภัย (SAST)"),
    "trivy-dep": ("ไลบรารีที่ใช้", "ตรวจไลบรารีภายนอกที่โปรเจกต์ติดตั้ง ว่ามีช่องโหว่ที่ประกาศแล้วหรือไม่"),
    "trivy-container": ("Docker image", "ตรวจแพ็กเกจของระบบปฏิบัติการใน Docker image"),
    "zap": ("เว็บที่รันอยู่", "ทดสอบเว็บที่เปิดใช้งานจริงจากภายนอก เหมือนที่ผู้โจมตีเห็น (DAST)"),
}

# ช่องโหว่บางชนิดพบหลายสิบตำแหน่ง แสดงเท่านี้พอให้เห็นภาพ ที่เหลือบอกเป็นจำนวน
MAX_REPORT_LOCATIONS = 5
TOP_PRIORITY_COUNT = 10


def build_overview(findings, top_findings_data) -> dict:
    by_severity = {severity: 0 for severity in SEVERITY_ORDER}
    by_tool: dict[str, int] = {}
    for f in findings:
        if f.severity_normalized in by_severity:
            by_severity[f.severity_normalized] += 1
        by_tool[f.tool] = by_tool.get(f.tool, 0) + 1

    plan, plan_total = merge_plans(f["fix"] for f in top_findings_data if f.get("fix"))
    level = risk_level(by_severity)
    title, advice = RISK_SUMMARY[level]
    total = len(findings)
    largest_tool = max(by_tool.values(), default=0)
    return {
        "risk_level": level,
        "title": title,
        "advice": advice,
        "worst_label": SEVERITY_GUIDE[level][0] if level != "none" else None,
        "worst_count": by_severity.get(level, 0),
        "total": total,
        "actionable": total - by_severity["info"],
        "unique_issues": len(top_findings_data),
        "fixable": sum(1 for f in findings if is_fixable(f)),
        "severities": [
            {
                "key": severity,
                "label": SEVERITY_GUIDE[severity][0],
                "meaning": SEVERITY_GUIDE[severity][1],
                "action": SEVERITY_GUIDE[severity][2],
                "count": by_severity[severity],
            }
            for severity in SEVERITY_ORDER
        ],
        "tools": [
            {
                "tool": tool,
                "label": TOOL_GUIDE.get(tool, (tool, "เครื่องมือสแกน"))[0],
                "checks": TOOL_GUIDE.get(tool, (tool, "เครื่องมือสแกน"))[1],
                "count": count,
                "percent": round(100 * count / largest_tool) if largest_tool else 0,
            }
            for tool, count in sorted(by_tool.items(), key=lambda item: -item[1])
        ],
        # สิ่งที่ต้องทำ รวมช่องโหว่ที่แก้ด้วยวิธีเดียวกันไว้ด้วยกัน
        "plan": plan,
        "plan_total": plan_total,
        "plan_count": sum(item["count"] for item in plan),
        # info เป็นแค่ข้อสังเกต ไม่นำมาจัดอันดับสิ่งที่ต้องแก้
        "priorities": [f for f in top_findings_data if f["severity"] != "info"][:TOP_PRIORITY_COUNT],
    }


def get_remediation_workaround(session, cwe_id: str, package_name: str = None, version: str = None) -> str | None:
    if not cwe_id:
        return None 

    normalized = normalize_cwe_id(cwe_id)
    if normalized is None:
        return  None

    mapping = session.get(CweOwaspMapping, normalized)
    if mapping is None or mapping.remediation_workaround is None:
        return None

    template = mapping.remediation_workaround
    return (template
            .replace("{package}", package_name or "library นี้")
            .replace("{version}", version or "ที่ใช้อยู่"))


def build_report_data(session, project_id: int):
    open_findings = Finding.status == "open"

    severity_counts = (
        session.query(Finding.severity_normalized, func.count(Finding.id))
        .filter(Finding.project_id == project_id)
        .filter(open_findings)
        .group_by(Finding.severity_normalized)
        .all()
    )

    print("จำนวนแยกตาม severity:", severity_counts)

    severity_data = [
        {"severity": row[0], "count": row[1]}
        for row in severity_counts
    ]

    all_findings_sorted = (
        session.query(Finding)
        .filter(Finding.project_id == project_id)
        .filter(open_findings)
        .order_by(Finding.risk_score.desc().nulls_last())
        .all()
    )

    grouped = defaultdict(list)
    for f in all_findings_sorted:
        grouped[f.tool_rule_id].append(f)

    top_findings_data = []
    for tool_rule_id, finding_groups in grouped.items():
        primary = max(finding_groups, key=lambda x: x.risk_score or 0)
        sources = sorted(set(f.tool for f in finding_groups))

        location_detail = []
        for f in finding_groups:
            detail = extract_location_detail(f.location_type, f.location)
            location_detail.append(f"[{f.tool}] {detail}")


        package_name = None
        package_version = None 

        if primary.location_type == "dependency":
            dep = primary.location.get("dependency", {})
            package_name = dep.get("package_name")
            package_version = dep.get("installed_version")
        elif primary.location_type == "container_image":
            img = primary.location.get("container_image", {})
            package_name = img.get("os_package")
            package_version = img.get("installed_version")

        remediation_workaround = get_remediation_workaround(session, primary.cwe_id, package_name, package_version)
        fix = build_fix(finding_groups, normalize_cwe_id(primary.cwe_id), remediation_workaround)
        cwe_mapping = session.get(CweOwaspMapping, normalize_cwe_id(primary.cwe_id)) if normalize_cwe_id(primary.cwe_id) else None
        cwe_name = cwe_mapping.description if cwe_mapping else None
        top_findings_data.append({
            "title": primary.title,
            "risk_score": primary.risk_score,
            "epss_score": primary.epss_score,
            "tool": ", ".join(sources),
            "severity": primary.severity_normalized,
            "severity_label": SEVERITY_GUIDE.get(primary.severity_normalized, (primary.severity_normalized,))[0],
            "tool_label": ", ".join(TOOL_GUIDE.get(tool, (tool,))[0] for tool in sources),
            "location_count": len(location_detail),
            "locations": location_detail[:MAX_REPORT_LOCATIONS],
            "description_short": short_text(primary.description),
            "fix": fix,
            "card": build_card(finding_groups, fix, normalize_cwe_id(primary.cwe_id), cwe_name, remediation_workaround),
            "owasp_category": primary.owasp_category,
            "cwe_id": primary.cwe_id, 
            "location_label": LOCATION_TYPE_LABELS.get(primary.location_type, primary.location_type),
            "location_detail": " | ".join(location_detail),
            "remediation_workaround": remediation_workaround,

        })

    top_findings_data.sort(key=lambda x: x["risk_score"] or 0, reverse=True)

    print("\n--- Top 5 Finding ที่อันตรายที่สุด ---")
    for item in top_findings_data[:5]:
        print(item["title"][:100], "| risk_score:", item["risk_score"], " | tool:", item["tool"])

    overview = build_overview(all_findings_sorted, top_findings_data)
    # ในรายการทั้งหมด แต่ละแถวอ้างถึงข้อในแผนการแก้ แทนการเขียนวิธีแก้ซ้ำทุกแถว
    plan_index = {item["key"]: number for number, item in enumerate(overview["plan"], start=1)}
    for item in top_findings_data:
        keys = {entry["key"] for entry in (item.get("fix") or {}).get("plan", [])}
        item["plan_refs"] = sorted(plan_index[key] for key in keys if key in plan_index)
    return severity_data, top_findings_data, overview


def path_for_database(path: str) -> str:
    # เก็บแบบนับจากโฟลเดอร์โปรเจกต์และใช้ / API จึงเปิดไฟล์ได้ทั้งบน Windows และใน Docker (/app)
    try:
        relative = os.path.relpath(path, BASE_DIR)
    except ValueError:
        # คนละไดรฟ์ (เช่น D:) ทำเป็น path แบบสัมพัทธ์ไม่ได้
        return path
    if relative.startswith(".."):
        return path
    return relative.replace(os.sep, "/")


def generate_report(session, project: Project, scan_job_id: int | None = None, output_dir: str | None = None) -> str:
    from weasyprint import HTML

    severity_data, top_findings_data, overview = build_report_data(session, project.id)

    now = datetime.now()
    report_date = now.strftime("%Y-%m-%d %H:%M")
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", project.name)
    report_dir = os.path.join(output_dir or REPORTS_DIR, f"{safe_name}_{now.strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(report_dir, exist_ok=True)

    context = dict(
        project_name=project.name,
        report_date=report_date,
        severity_data=severity_data,
        top_findings=top_findings_data,
        overview=overview,
    )
    report_html = env.get_template("report_template.html").render(**context)
    dashboard_html = env.get_template("dashboard_template.html").render(**context)

    # คัดลอก CSS ไปไว้ข้างไฟล์ HTML เพื่อให้เปิดจากโฟลเดอร์รายงานได้ตรงๆ
    for css in ("report_style.css", "dashboard_style.css"):
        shutil.copy(os.path.join(TEMPLATES_DIR, css), report_dir)

    with open(os.path.join(report_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(report_html)
    dashboard_path = os.path.join(report_dir, "dashboard.html")
    with open(dashboard_path, "w", encoding="utf-8") as f:
        f.write(dashboard_html)

    pdf_path = os.path.join(report_dir, "security_report.pdf")
    HTML(string=report_html, base_url=TEMPLATES_DIR).write_pdf(pdf_path)

    if scan_job_id is not None:
        session.add(Report(
            scan_job_id=scan_job_id,
            file_path=path_for_database(pdf_path),
            summary={
                "severity": {row["severity"]: row["count"] for row in severity_data},
                "total_open": sum(row["count"] for row in severity_data),
            },
        ))
        session.commit()

    print(f"\nสร้างรายงานสำเร็จที่ {report_dir}")
    print("  - dashboard.html (เปิดในเบราว์เซอร์)")
    print("  - report.html")
    print("  - security_report.pdf")
    return report_dir


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="สร้างรายงานจาก finding ที่อยู่ในฐานข้อมูล")
    parser.add_argument("--project", required=True, help="ชื่อโปรเจกต์")
    parser.add_argument("--output-dir", help="โฟลเดอร์เก็บรายงาน (ค่าเริ่มต้น: reports ในโฟลเดอร์โปรเจกต์)")
    args = parser.parse_args()

    with Session(engine) as session:
        project = session.query(Project).filter(Project.name == args.project).first()
        if project is None:
            raise SystemExit(f"ไม่พบโปรเจกต์ '{args.project}'")
        generate_report(session, project, output_dir=args.output_dir)
