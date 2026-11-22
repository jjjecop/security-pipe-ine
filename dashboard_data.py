# ฟังก์ชันจัดข้อมูลสำหรับหน้า Dashboard แยกจาก main.py เพื่อทดสอบได้โดยไม่ต้องเปิดฐานข้อมูล
from collections import Counter

from security_gate import SEVERITY_ORDER

# ระดับที่ถือว่าเป็นช่องโหว่ที่ต้องจัดการ ส่วน info เป็นแค่ข้อสังเกต ไม่นับเป็นความเสี่ยง
ACTIONABLE_SEVERITIES = ("critical", "high", "medium", "low")
UNMAPPED_OWASP = "ไม่ระบุหมวด"


def risk_level(by_severity: dict[str, int]) -> str:
    # ระดับความเสี่ยงรวมของโปรเจกต์ = ระดับร้ายแรงที่สุดที่ยังมีช่องโหว่เปิดอยู่
    for severity in ACTIONABLE_SEVERITIES:
        if by_severity.get(severity, 0) > 0:
            return severity
    return "none"


def group_key(finding) -> str:
    # ช่องโหว่ชนิดเดียวกัน (กฎเดียวกันหรือ CVE เดียวกัน) ที่พบหลายตำแหน่งถือเป็นกลุ่มเดียว เหมือนในรายงาน PDF
    return finding.tool_rule_id or finding.title


def fixed_version(finding) -> str | None:
    location = finding.location or {}
    detail = location.get("dependency") or location.get("container_image") or {}
    return detail.get("fixed_version") or None


def is_fixable(finding) -> bool:
    # มีเวอร์ชันที่แก้ไขแล้ว แก้ได้ด้วยการอัปเกรด ไม่ต้องแก้โค้ด
    return fixed_version(finding) is not None


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def group_findings(findings) -> list[dict]:
    groups: dict[str, list] = {}
    for finding in findings:
        groups.setdefault(group_key(finding), []).append(finding)

    result = []
    for key, members in groups.items():
        primary = max(members, key=lambda f: (f.risk_score or 0, -f.id))
        epss_scores = [f.epss_score for f in members if f.epss_score is not None]
        result.append(
            {
                "key": key,
                "id": primary.id,
                "title": primary.title,
                "rule_id": primary.tool_rule_id,
                "severity": min((f.severity_normalized for f in members), key=severity_rank),
                "risk_score": primary.risk_score,
                "epss_score": max(epss_scores) if epss_scores else None,
                "cwe_id": primary.cwe_id,
                "owasp_category": primary.owasp_category,
                "tools": sorted({f.tool for f in members}),
                "count": len(members),
                "fixable_count": sum(1 for f in members if is_fixable(f)),
                "location": primary.location,
            }
        )
    # เสี่ยงมากสุดขึ้นก่อน คะแนนเท่ากันให้กลุ่มที่พบหลายจุดขึ้นก่อน
    result.sort(key=lambda g: (-(g["risk_score"] or 0), -g["count"], g["id"]))
    return result


def count_by_owasp(findings) -> dict[str, int]:
    counts = Counter(
        f.owasp_category or UNMAPPED_OWASP for f in findings if f.severity_normalized in ACTIONABLE_SEVERITIES
    )
    return dict(counts.most_common())


def build_trend(rows) -> list[dict]:
    # rows = (scan_job_id, เวลาเริ่มสแกน, summary ของรายงาน) เรียงจากเก่าไปใหม่
    # งานที่สร้างรายงานซ้ำหลายครั้งใช้ฉบับล่าสุด
    points: dict[int, dict] = {}
    for job_id, created_at, summary in rows:
        severity = (summary or {}).get("severity")
        if not isinstance(severity, dict):
            continue
        points[job_id] = {
            "scan_job_id": job_id,
            "created_at": created_at,
            "total_open": sum(int(v or 0) for v in severity.values()),
            "by_severity": {name: int(severity.get(name) or 0) for name in SEVERITY_ORDER},
        }
    return list(points.values())


CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    # ชื่อช่องโหว่และ path มาจากโค้ดที่ถูกสแกน ถ้าขึ้นต้นด้วย = + - @ Excel จะรันเป็นสูตร (CSV injection)
    # จึงเติม ' นำหน้าให้เป็นข้อความธรรมดา
    text = "" if value is None else str(value)
    if text.startswith(CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def describe_location(finding) -> str:
    location = finding.location or {}
    if "code" in location:
        code = location["code"]
        line = code.get("line_start")
        return f"{code.get('file_path')}:{line}" if line else str(code.get("file_path"))
    if "dependency" in location:
        dep = location["dependency"]
        return f"{dep.get('package_name')} {dep.get('installed_version')}"
    if "container_image" in location:
        img = location["container_image"]
        return f"{img.get('os_package')} {img.get('installed_version')} ({img.get('image_ref')})"
    if "http_endpoint" in location:
        http = location["http_endpoint"]
        return f"{http.get('method')} {http.get('url')}"
    return ""
