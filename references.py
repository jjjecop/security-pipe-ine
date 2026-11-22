# เลือกลิงก์อ้างอิงที่ผู้อ่านควรเปิดดู จากรายการยาว ๆ ที่ Trivy ส่งมา (บางช่องโหว่มีเกิน 50 ลิงก์)
# เรียงตามความน่าเชื่อถือ: ประกาศของ GitHub, NVD, ประกาศของโปรเจกต์เอง, commit ที่แก้, Red Hat / distro
import re

MAX_REFERENCES = 6

PRIORITY = (
    (re.compile(r"^https://github\.com/advisories/GHSA-"), "GitHub Advisory"),
    (re.compile(r"^https://nvd\.nist\.gov/vuln/detail/"), "NVD"),
    (re.compile(r"^https://github\.com/[^/]+/[^/]+/security/advisories/"), "ประกาศของผู้พัฒนา"),
    (re.compile(r"^https://github\.com/[^/]+/[^/]+/(commit|pull)/"), "การแก้ไขในซอร์สโค้ด"),
    (re.compile(r"^https://github\.com/[^/]+/[^/]+/issues/"), "issue ที่รายงาน"),
    (re.compile(r"^https://access\.redhat\.com/security/cve/"), "Red Hat"),
    (re.compile(r"^https://security-tracker\.debian\.org/"), "Debian"),
    (re.compile(r"^https://ubuntu\.com/security/"), "Ubuntu"),
    (re.compile(r"^https://security\.alpinelinux\.org/"), "Alpine"),
)
# ซ้ำกับ NVD หรือเป็นรายการทั่วไปที่ไม่มีรายละเอียดเพิ่ม
SKIP = re.compile(r"^https?://(cve\.mitre\.org|www\.cve\.org|lists\.|bugzilla\.redhat\.com/show_bug|linux\.oracle\.com|errata\.)")
SAFE_URL = re.compile(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?$")


def label_for(url: str) -> str:
    for pattern, label in PRIORITY:
        if pattern.match(url):
            return label
    return url.split("/")[2]


def pick_references(urls, limit: int = MAX_REFERENCES) -> list[dict]:
    # รับเฉพาะ https และตัวอักษรของ URL ที่ถูกต้อง ลิงก์มาจากฐานข้อมูลช่องโหว่ภายนอก
    seen, ranked = set(), []
    for url in urls or []:
        url = (url or "").strip()
        if not SAFE_URL.match(url) or SKIP.match(url) or url in seen:
            continue
        seen.add(url)
        rank = next((i for i, (pattern, _) in enumerate(PRIORITY) if pattern.match(url)), len(PRIORITY))
        ranked.append((rank, len(ranked), url))
    ranked.sort()
    return [{"label": label_for(url), "url": url} for _, _, url in ranked[:limit]]
