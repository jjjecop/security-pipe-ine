# ดึง "วิธีแก้อื่นนอกจากอัปเดต" จากประกาศช่องโหว่ทางการ แล้วเก็บไว้กับ finding
# - GitHub Advisory (ผ่าน OSV API): ส่วน "Workarounds" ที่ผู้พัฒนาไลบรารีเขียนไว้
# - Red Hat: คำอธิบายผลกระทบ (statement) และวิธีลดความเสี่ยง (mitigation) ของแพ็กเกจระบบปฏิบัติการ
# ข้อความเป็นของแหล่งต้นทาง (ภาษาอังกฤษ) ไม่ได้แต่งเพิ่ม และเก็บ URL ไว้ให้ผู้อ่านตรวจสอบเอง
import json
import os
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from dotenv import load_dotenv

from models import Finding

# โหลด .env ก่อนต่อ internet เพื่อให้ใช้ ca-bundle ของเครื่องได้ (เหมือน epss.py)
load_dotenv()

OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/{id}.json"
GHSA_PAGE = "https://github.com/advisories/{id}"
REDHAT_PAGE = "https://access.redhat.com/security/cve/{id}"

GHSA_ID = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
TOOLS = ("trivy-dep", "trivy-container")
OS_PURL = re.compile(r"^pkg:(apk|deb|rpm)/")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH = os.path.join(BASE_DIR, "reports", ".advisory_cache.json")
CACHE_DAYS = 7
MAX_TEXT = 1200
WORKERS = 8
TIMEOUT = 15

WORKAROUND_HEADING = re.compile(r"^\s*(#{1,6}\s*|\*\*)\s*(workarounds?|mitigations?|work-arounds?)\b[^\n]*$", re.I | re.M)
ANY_HEADING = re.compile(r"^\s*(#{1,6}\s+\S|\*\*[^*\n]+\*\*\s*:?\s*$)", re.M)
# ประโยคที่บอกว่า "ไม่มีวิธีอื่น" ต้องรายงานแบบนั้น ไม่ใช่ถือเป็นวิธีแก้
NO_WORKAROUND = re.compile(r"^\s*(none\.?|n/a|there (are|is) no (known )?(workarounds?|mitigations?)|no (known )?(workarounds?|mitigations?)( (are|is) (known|available))?)", re.I)
REDHAT_BOILERPLATE = re.compile(r"either not available or the currently available options do not meet", re.I)


def clean_markdown(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r"\1 (\2)", text)   # [ข้อความ](url) -> ข้อความ (url)
    text = re.sub(r"<[^>]+>", "", text)
    lines = [line.rstrip() for line in text.strip().splitlines()]
    text = "\n".join(line for i, line in enumerate(lines) if line or (i and lines[i - 1]))
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1].rstrip() + "…"


def extract_workaround(details: str | None) -> tuple[str | None, bool]:
    # คืน (ข้อความวิธีแก้, ประกาศบอกตรง ๆ ว่าไม่มีวิธีอื่น)
    if not details:
        return None, False
    match = WORKAROUND_HEADING.search(details)
    if not match:
        return None, False
    rest = details[match.end():]
    following = ANY_HEADING.search(rest)
    body = clean_markdown(rest[: following.start()] if following else rest)
    if not body:
        return None, False
    if NO_WORKAROUND.match(body) and len(body) < 160:
        return None, True
    return body, False


def parse_osv(data: dict) -> dict:
    text, none_stated = extract_workaround(data.get("details"))
    return {"workaround": text, "none_stated": none_stated, "summary": data.get("summary")}


def parse_redhat(data: dict) -> dict:
    mitigation = data.get("mitigation")
    if isinstance(mitigation, dict):
        mitigation = mitigation.get("value")
    if not isinstance(mitigation, str) or REDHAT_BOILERPLATE.search(mitigation):
        mitigation = None
    statement = data.get("statement") if isinstance(data.get("statement"), str) else None
    return {
        "mitigation": clean_markdown(mitigation) if mitigation else None,
        "statement": clean_markdown(statement) if statement else None,
    }


def fetch_json(url: str, timeout: int = TIMEOUT) -> dict | None:
    # URL สร้างจากแม่แบบ https ที่เขียนตายตัว และรหัสที่ผ่าน regex แล้วเท่านั้น
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            return json.load(response)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {}   # ไม่มีข้อมูล ไม่ใช่ error เก็บใน cache ได้
        return None
    except (OSError, ValueError):
        return None


def load_cache(path: str = CACHE_PATH) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    limit = time.time() - CACHE_DAYS * 86400
    return {k: v for k, v in data.items() if isinstance(v, dict) and v.get("at", 0) >= limit}


def save_cache(cache: dict, path: str = CACHE_PATH) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass


def lookup_all(ghsa_ids, cve_ids, cache: dict, fetch=fetch_json) -> dict:
    # ดึงพร้อมกันหลายตัว ตัวที่อยู่ใน cache แล้วไม่ดึงซ้ำ ตัวที่ดึงไม่สำเร็จไม่เก็บ cache (ลองใหม่รอบหน้า)
    jobs = [("osv:" + g, OSV_URL.format(id=g), parse_osv) for g in sorted(ghsa_ids) if GHSA_ID.match(g)]
    jobs += [("redhat:" + c, REDHAT_URL.format(id=c), parse_redhat) for c in sorted(cve_ids) if CVE_ID.match(c)]
    todo = [job for job in jobs if job[0] not in cache]

    def run(job):
        key, url, parse = job
        data = fetch(url)
        return key, (None if data is None else dict(parse(data) if data else {}, at=time.time()))

    failed = 0
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for key, value in pool.map(run, todo):
            if value is None:
                failed += 1
            else:
                cache[key] = value
    return {"fetched": len(todo) - failed, "failed": failed, "cached": len(jobs) - len(todo)}


def advisory_for(detail: dict, cve_id: str | None, cache: dict) -> dict:
    # รวมสิ่งที่ประกาศทางการบอกไว้ของ finding หนึ่งตัว
    workarounds, notes, checked = [], [], []
    for ghsa in detail.get("vendor_ids") or []:
        entry = cache.get("osv:" + ghsa)
        if entry is None:
            continue
        url = GHSA_PAGE.format(id=ghsa)
        checked.append({"source": f"GitHub Advisory {ghsa}", "url": url})
        if entry.get("workaround"):
            workarounds.append({"source": f"GitHub Advisory {ghsa}", "url": url, "text": entry["workaround"]})
        elif entry.get("none_stated"):
            notes.append({"source": f"GitHub Advisory {ghsa}", "url": url, "text": "ประกาศระบุว่าไม่มีวิธีแก้อื่นนอกจากอัปเดต"})
    entry = cache.get("redhat:" + (cve_id or ""))
    if entry:
        url = REDHAT_PAGE.format(id=cve_id)
        checked.append({"source": f"Red Hat {cve_id}", "url": url})
        if entry.get("mitigation"):
            workarounds.append({"source": f"Red Hat {cve_id}", "url": url, "text": entry["mitigation"]})
        if entry.get("statement"):
            notes.append({"source": f"Red Hat {cve_id}", "url": url, "text": entry["statement"]})
    return {"workarounds": workarounds, "notes": notes, "checked": checked}


def apply_advisories(session, project_id: int, cache_path: str = CACHE_PATH, fetch=fetch_json) -> None:
    findings = (
        session.query(Finding)
        .filter(Finding.project_id == project_id)
        .filter(Finding.status == "open")
        .filter(Finding.tool.in_(TOOLS))
        .all()
    )
    ghsa_ids, cve_ids = set(), set()
    for f in findings:
        detail = (f.location or {}).get(f.location_type) or {}
        ghsa_ids.update(detail.get("vendor_ids") or [])
        # Red Hat มีข้อมูลของแพ็กเกจระบบปฏิบัติการ ซึ่งไม่มีประกาศของ GitHub
        if OS_PURL.match(detail.get("purl") or "") or not detail.get("vendor_ids"):
            cve_ids.add(f.tool_rule_id or "")

    cache = load_cache(cache_path)
    stats = lookup_all(ghsa_ids, cve_ids, cache, fetch)
    save_cache(cache, cache_path)

    with_workaround = 0
    for f in findings:
        location = dict(f.location or {})
        detail = dict(location.get(f.location_type) or {})
        detail["advisory"] = advisory_for(detail, f.tool_rule_id, cache)
        with_workaround += bool(detail["advisory"]["workarounds"])
        location[f.location_type] = detail
        # กำหนด dict ใหม่ทั้งก้อน SQLAlchemy จึงรู้ว่าคอลัมน์ JSON เปลี่ยน
        f.location = location
    session.commit()
    print(f"ประกาศช่องโหว่: ดึงใหม่ {stats['fetched']} | จาก cache {stats['cached']} | ดึงไม่สำเร็จ {stats['failed']} "
          f"| finding ที่มีวิธีแก้อื่นจากประกาศ {with_workaround} จาก {len(findings)}")
