# จัดข้อมูลของช่องโหว่หนึ่งชนิด (อาจพบหลายตำแหน่ง) เป็นการ์ด 5 หัวข้อ ใช้ทั้งรายงาน PDF และหน้า Dashboard
#   ช่องโหว่อะไร / เกิดที่ไหน / แก้อย่างไรนอกจากอัปเดต / ถ้าจะอัปเดต / อ้างอิง
# ทุกวิธีแก้ระบุแหล่งที่มา: ประกาศช่องโหว่ทางการ, เครื่องมือสแกน, การตรวจโค้ดของโปรเจกต์ หรือแนวทางทั่วไปตาม CWE
import re

from cheatsheet_lookup import DIRECT_MAP
from fix_advice import short_text

CATEGORIES = {
    "code": "code",
    "http_endpoint": "web",
    "dependency": "library",
    "container_image": "image",
}
MAX_LOCATIONS = 5
MAX_REFERENCES = 8
SAFE_RULE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,200}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_NUMBER = re.compile(r"(\d+)$")


def detail_of(f) -> dict:
    return (f.location or {}).get(f.location_type) or {}


def cwe_number(cwe_id: str | None) -> int | None:
    match = CWE_NUMBER.search((cwe_id or "").strip())
    return int(match.group(1)) if match and int(match.group(1)) > 0 else None


def add_ref(refs: list, label: str, url: str | None) -> None:
    if url and url.startswith("https://") and url not in {r["url"] for r in refs}:
        refs.append({"label": label, "url": url})


def describe_place(f) -> str:
    d = detail_of(f)
    if f.location_type == "code":
        line = d.get("line_start")
        return f"ไฟล์ {d.get('file_path')}" + (f" บรรทัด {line}" if line else "")
    if f.location_type == "http_endpoint":
        param = d.get("parameter")
        return f"{d.get('method') or 'GET'} {d.get('url')}" + (f" (พารามิเตอร์ {param})" if param else "")
    if f.location_type == "dependency":
        return f"แพ็กเกจ {d.get('package_name')} รุ่น {d.get('installed_version')} (จาก package-lock.json)"
    if f.location_type == "container_image":
        path = d.get("pkg_path")
        place = f" ที่ /{path.rsplit('/package.json', 1)[0]}" if path else ""
        return f"แพ็กเกจ {d.get('os_package')} รุ่น {d.get('installed_version')} ใน Docker image {d.get('image_ref')}{place}"
    return ""


def build_card(members, fix: dict, cwe_id: str | None = None, cwe_name: str | None = None,
               cwe_advice: str | None = None) -> dict:
    members = list(members)
    primary = max(members, key=lambda f: (f.risk_score or 0, -(f.id or 0)))
    category = CATEGORIES.get(primary.location_type, "library")
    rule_id = primary.tool_rule_id or ""
    cwe = cwe_number(cwe_id or primary.cwe_id)

    # ---------- ช่องโหว่อะไร ----------
    what = {
        "description": short_text(primary.description, 450),
        "cwe": f"CWE-{cwe}" + (f" {cwe_name}" if cwe_name else "") if cwe else None,
        "id": rule_id if CVE_ID.match(rule_id) else None,
    }

    # ---------- เกิดที่ไหน ----------
    where, seen = [], set()
    for step in fix.get("upgrades") or []:
        line = step.get("where")
        if line and line not in seen:
            seen.add(line)
            where.append(line)
    places = list(dict.fromkeys(describe_place(f) for f in members))
    hint = (detail_of(primary).get("app_hints") or {})
    if category == "web" and hint.get("express_app"):
        app = hint["express_app"]
        where.append(f"เว็บนี้รันจากแอป Express ที่สร้างใน {app['file']} บรรทัด {app['line']}")
    evidence = next((detail_of(f).get("attack_evidence") for f in members if detail_of(f).get("attack_evidence")), None)

    # ---------- แก้อย่างไรนอกจากอัปเดต ----------
    workarounds, notes, checked = [], [], []
    for f in members:
        advisory = detail_of(f).get("advisory") or {}
        for item in advisory.get("workarounds") or []:
            # ช่องโหว่เดียวกันพบทั้งใน package-lock.json และใน image ประกาศเดียวกันต้องแสดงครั้งเดียว
            source = f"จากประกาศ {item['source']}"
            if source not in {w.get("source") for w in workarounds}:
                workarounds.append({"source": source, "url": item["url"], "text": item["text"]})
        for item in advisory.get("notes") or []:
            if (item["source"], item["text"]) not in {(n["source"], n["text"]) for n in notes}:
                notes.append({"source": item["source"], "url": item["url"], "text": item["text"]})
        for item in advisory.get("checked") or []:
            if item["source"] not in {c["source"] for c in checked}:
                checked.append(item)

    # วิธีที่ได้จากการตรวจโปรเจกต์ (ลบ npm ออกจาก image, ถอดไลบรารีที่ไม่ได้ใช้)
    for step in fix.get("upgrades") or []:
        for a in step.get("actions") or []:
            if a.get("kind") == "workaround":
                workarounds.append({"source": "จากการตรวจโปรเจกต์ (Dockerfile, package.json, โค้ด)", "url": None,
                                    "text": a["text"], "code": a.get("code")})

    # วิธีแก้ในโค้ดของแอป (กฎที่เขียนไว้ อ้างอิงตำแหน่งจริงในโค้ด)
    for rule in fix.get("code_fixes") or []:
        workarounds.append({"source": "แนวทางแก้ในโค้ดของแอป", "url": None, "title": rule["title"],
                            "steps": rule["actions"]})

    # คำแนะนำของ ZAP เป็นของเครื่องมือเอง อ้างอิงได้
    zap_solution = next((f.remediation for f in members if f.tool == "zap" and f.remediation), None)
    if zap_solution and SAFE_RULE_ID.match(rule_id):
        workarounds.append({"source": f"จาก ZAP (การแจ้งเตือน {rule_id})", "url": f"https://www.zaproxy.org/docs/alerts/{rule_id}/",
                            "text": zap_solution})

    # แนวทางทั่วไปตาม CWE: ใช้เมื่อไม่มีวิธีที่เจาะจงกว่า และ fix_advice ไม่ได้ตัดทิ้ง (เช่นแพ็กเกจระบบปฏิบัติการ)
    specific = any(w["source"].startswith("จากประกาศ") or w.get("steps") for w in workarounds)
    general = fix.get("general_advice") or (cwe_advice if category in ("code", "web") else None)
    if general and not specific:
        sheet = DIRECT_MAP.get(f"CWE-{cwe}") if cwe else None
        source = f"แนวทางทั่วไปของ CWE-{cwe} (สรุปด้วย AI จาก OWASP {sheet.replace('_', ' ')} Cheat Sheet)" if sheet \
            else f"แนวทางทั่วไปของ CWE-{cwe} (สรุปด้วย AI)" if cwe else "แนวทางทั่วไป"
        url = f"https://cheatsheetseries.owasp.org/cheatsheets/{sheet}_Cheat_Sheet.html" if sheet else None
        if category in ("library", "image"):
            source = "ถ้ายังอัปเดตไม่ได้: " + source
        workarounds.append({"source": source, "url": url, "text": general})

    if fix.get("info_only"):
        none_text = "เป็นข้อสังเกตจากเครื่องมือ ไม่ใช่ช่องโหว่ ไม่ต้องแก้"
    elif checked:
        none_text = ("ประกาศที่ตรวจ (" + ", ".join(c["source"] for c in checked) + ") ไม่ได้ระบุวิธีแก้อื่น "
                     "วิธีแก้คืออัปเดตตามหัวข้อถัดไป")
    elif category in ("library", "image"):
        none_text = "ยังไม่ได้ตรวจประกาศช่องโหว่ (สแกนแบบไม่ต่อ internet หรือไม่มีรหัส GHSA/CVE) วิธีแก้ที่ทราบคืออัปเดตตามหัวข้อถัดไป"
    else:
        none_text = "ยังไม่มีวิธีแก้เฉพาะสำหรับรายการนี้ ดูรายละเอียดจากลิงก์อ้างอิง"

    # ---------- ถ้าจะอัปเดต ----------
    updates = []
    for step in fix.get("upgrades") or []:
        update_actions = [a for a in step.get("actions") or [] if a.get("kind", "update") == "update"]
        warn = (f"เปลี่ยนเวอร์ชันหลัก {step['major_from']} → {step['major_to']} อาจมีผลกับโค้ดเดิม ควรทดสอบหลังอัปเดต"
                if step.get("major_change") else None)
        updates.append({"headline": step["headline"], "actions": update_actions, "warn": warn})
    if fix.get("no_fix_packages"):
        updates.append({"headline": "ยังไม่มีรุ่นที่แก้ไขแล้วของ " + ", ".join(fix["no_fix_packages"]), "actions": [], "warn": None})
    update_notes = [n for n in fix.get("notes") or [] if "base image" in n or "build Docker image" in n]

    # ---------- อ้างอิง ----------
    references = []
    for f in members:
        d = detail_of(f)
        for ghsa in d.get("vendor_ids") or []:
            if re.match(r"^GHSA(-[0-9a-z]{4}){3}$", ghsa):
                add_ref(references, f"GitHub Advisory {ghsa}", f"https://github.com/advisories/{ghsa}")
    if CVE_ID.match(rule_id):
        add_ref(references, f"NVD {rule_id}", f"https://nvd.nist.gov/vuln/detail/{rule_id}")
    for item in checked:
        add_ref(references, item["source"], item["url"])
    for f in members:
        for ref in detail_of(f).get("references") or []:
            add_ref(references, ref["label"], ref["url"])
    if primary.tool == "zap" and SAFE_RULE_ID.match(rule_id):
        add_ref(references, f"ZAP การแจ้งเตือน {rule_id}", f"https://www.zaproxy.org/docs/alerts/{rule_id}/")
    if primary.tool == "semgrep" and SAFE_RULE_ID.match(rule_id):
        add_ref(references, "กฎของ Semgrep", f"https://semgrep.dev/r/{rule_id}")
    if cwe:
        sheet = DIRECT_MAP.get(f"CWE-{cwe}")
        if sheet and category in ("code", "web"):
            add_ref(references, f"OWASP {sheet.replace('_', ' ')} Cheat Sheet",
                    f"https://cheatsheetseries.owasp.org/cheatsheets/{sheet}_Cheat_Sheet.html")
        add_ref(references, f"CWE-{cwe} (MITRE)", f"https://cwe.mitre.org/data/definitions/{cwe}.html")

    return {
        "category": category,
        "what": what,
        "where": where,
        "places": places[:MAX_LOCATIONS],
        "place_count": len(places),
        "snippets": fix.get("snippets") or [],
        "evidence": short_text(evidence, 200) if evidence else None,
        "workarounds": workarounds,
        "notes": notes,
        "none_text": none_text,
        "updates": updates,
        "update_notes": update_notes,
        "references": references[:MAX_REFERENCES],
    }
