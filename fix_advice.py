# สร้างวิธีแก้แบบเป็นขั้นตอนจากข้อมูลที่เครื่องมือสแกนให้มา ใช้ทั้งรายงาน PDF และหน้า Dashboard
# หลักการ: บอกว่าแพ็กเกจมาจากไหน และต้องแก้ไฟล์ไหน บรรทัดไหน จากข้อมูลจริง
# (PURL, PkgPath ของ Trivy, package-lock.json, Dockerfile, คำแนะนำของ ZAP)
# ส่วนคำแนะนำตาม CWE เป็นแนวทางทั่วไปของช่องโหว่ชนิดนั้น จึงติดป้ายไว้ให้ผู้อ่านรู้
import re
from urllib.parse import unquote

from dependency_paths import image_package_location
from fix_rules import ZAP_INFORMATIONAL, semgrep_rule, zap_rule
from security_gate import SEVERITY_ORDER

MAX_ITEMS = 5

# ชื่อแพ็กเกจและเวอร์ชันมาจากโปรเจกต์ที่ถูกสแกน ซึ่งคนนอกเขียนได้
# สร้างคำสั่งให้คัดลอกไปรันเฉพาะเมื่อเป็นตัวอักษรที่ปลอดภัย กันชื่อแปลก ๆ อย่าง "x; rm -rf /"
SAFE_NAME = re.compile(r"^[@A-Za-z0-9][A-Za-z0-9@._/+-]*$")
SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:+~_-]*$")

OS_ECOSYSTEMS = ("apk", "deb", "rpm")

# อัปเดตแพ็กเกจของระบบปฏิบัติการทุกตัวในคำสั่งเดียว ใช้ในหน้า "แผนการแก้"
OS_UPGRADE_ALL = {
    "apk": "RUN apk upgrade --no-cache",
    "deb": "RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*",
    "rpm": "RUN dnf upgrade -y",
}

UPGRADE_COMMANDS = {
    "npm": "npm install {name}@{version}",
    "pypi": 'pip install "{name}=={version}"',
    "golang": "go get {name}@{go_version}",
    "apk": "RUN apk upgrade --no-cache {name}",
    "deb": "RUN apt-get update && apt-get install -y --only-upgrade {name}",
    "rpm": "RUN dnf upgrade -y {name}",
}


def version_numbers(version: str | None) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version or ""))


def best_fixed_version(installed: str | None, fixed: str | None) -> str | None:
    # Trivy อาจให้หลายเวอร์ชัน เช่น "8.18.0, 6.14.0" เลือกตัวที่เวอร์ชันหลักเดียวกับที่ใช้อยู่ก่อน
    # เพราะอัปเกรดในเวอร์ชันหลักเดิมมีโอกาสทำให้โค้ดเดิมพังน้อยกว่า
    candidates = [v.strip() for v in (fixed or "").split(",") if v.strip()]
    if not candidates:
        return None
    major = version_numbers(installed)[:1]
    same_major = [v for v in candidates if version_numbers(v)[:1] == major]
    return min(same_major or candidates, key=version_numbers)


def parse_purl(purl: str | None) -> tuple[str | None, str | None]:
    # pkg:apk/alpine/libcrypto1.1@1.1.1n-r0?arch=x86_64&distro=3.15.4 -> ("apk", "alpine 3.15.4")
    match = re.match(r"^pkg:([a-z]+)/([^?#]*)(?:\?([^#]*))?", purl or "")
    if not match:
        return None, None
    ecosystem, path, query = match.group(1), match.group(2), match.group(3) or ""
    distro = None
    if ecosystem in OS_ECOSYSTEMS:
        namespace = unquote(path.split("/")[0]) if "/" in path else ""
        release = dict(part.split("=", 1) for part in query.split("&") if "=" in part).get("distro", "")
        distro = " ".join(x for x in (namespace, unquote(release)) if x) or None
    return ecosystem, distro


def package_detail(location_type: str, location: dict) -> dict:
    return (location or {}).get(location_type) or {}


def safe(name: str | None, version: str | None = "0") -> bool:
    return bool(name and version and SAFE_NAME.match(name) and SAFE_VERSION.match(version))


def action(text: str, code: str | None = None, kind: str = "update") -> dict:
    # kind: "update" = อัปเดตแพ็กเกจ, "workaround" = แก้โดยไม่ต้องอัปเดต (เช่น ถอดออก, ลบ npm ออกจาก image)
    return {"text": text, "code": code, "kind": kind}


def from_position(dockerfile: dict | None) -> str:
    if dockerfile:
        return f"ต่อจากบรรทัด {dockerfile['from_line']} (FROM {dockerfile['from_image']}) ใน Dockerfile"
    return "ต่อจากบรรทัด FROM ของ stage สุดท้ายใน Dockerfile"


def os_package_advice(name, installed, fixed, distro, command, dockerfile):
    base = f" {dockerfile['from_image']} (Dockerfile บรรทัด {dockerfile['from_line']})" if dockerfile else ""
    where = f"แพ็กเกจของระบบปฏิบัติการ{f' ({distro})' if distro else ''} ที่มากับ base image{base} ไม่ใช่โค้ดหรือไลบรารีของแอป"
    actions = [action(f"เพิ่มบรรทัดนี้{from_position(dockerfile)} แล้ว build image ใหม่", command)] if command else []
    return f"อัปเดต {name} ใน Docker image จาก {installed} เป็น {fixed}", where, actions


def global_tool_advice(name, installed, fixed, place, dockerfile):
    tool, root = place["global_tool"], place["root"]
    full_path = f"{root}/node_modules/" + "/node_modules/".join(place["chain"])
    need = f" (ต้องเป็น {fixed} ขึ้นไป)" if fixed else " (ยังไม่มีรุ่นที่แก้ไข)"
    headline = f"{name} {installed} ที่อยู่ใน {tool} ของ base image{need}"
    where = (
        f"ไม่ใช่ไลบรารีของแอป แต่เป็นส่วนหนึ่งของ {tool} ที่ติดตั้งมากับ base image ที่ {full_path} "
        f"การอัปเกรดไลบรารีในโปรเจกต์จึงไม่ช่วย"
    )
    if tool != "npm":
        return headline, where, [action(f"อัปเดต {tool} ใน image เป็นรุ่นล่าสุด หรือถ้าแอปไม่ได้ใช้ ให้ลบ {root}/node_modules/{tool} ออกจาก image")]

    bins = " /usr/local/bin/npm /usr/local/bin/npx" if root == "/usr/local/lib" else ""
    remove = action("", f"RUN rm -rf {root}/node_modules/npm{bins}", "workaround")
    update = action(
        f"อัปเดต npm ใน image: เพิ่มบรรทัดนี้{from_position(dockerfile)} แล้ว build ใหม่และสแกนซ้ำเพื่อยืนยัน "
        "(npm รุ่นล่าสุดอาจไม่รองรับ Node.js รุ่นเก่า ถ้าติดตั้งไม่ได้ให้เปลี่ยน base image แทน)",
        "RUN npm install -g npm@latest",
    )

    runs_with_npm = dockerfile.get("runs_with_npm") if dockerfile else None
    if runs_with_npm is False:
        after = dockerfile.get("npm_run_line") or dockerfile["from_line"]
        user_line = dockerfile.get("user_line")
        position = f"ต่อจากบรรทัด {after} ของ Dockerfile"
        if user_line and user_line > after:
            position += f" (ต้องอยู่ก่อนบรรทัด {user_line} USER เพราะหลังจากนั้นไม่มีสิทธิ์ลบไฟล์ของระบบ)"
        remove["text"] = (
            f"วิธีที่แนะนำ: ลบ npm ออกจาก image เพราะแอปเริ่มด้วย {dockerfile['cmd']} (Dockerfile บรรทัด {dockerfile['cmd_line']}) "
            f"ไม่ได้ใช้ npm ตอนรัน เพิ่มบรรทัดนี้{position} วิธีนี้แก้ทุกช่องโหว่ที่อยู่ใน npm พร้อมกัน"
        )
        return headline, where, [remove, update]
    if runs_with_npm:
        return headline, where + f" และแอปเริ่มด้วย {dockerfile['cmd']} (Dockerfile บรรทัด {dockerfile['cmd_line']}) จึงลบ npm ออกไม่ได้", [update]
    remove["text"] = "ถ้าแอปไม่ได้เริ่มด้วยคำสั่ง npm (เช่นเริ่มด้วย node server.js) ลบ npm ออกจาก image ได้ โดยเพิ่มบรรทัดนี้หลังคำสั่ง npm install ใน Dockerfile วิธีนี้แก้ทุกช่องโหว่ใน npm พร้อมกัน"
    return headline, where, [update, remove]


def usage_text(detail: dict) -> str:
    # โค้ดของแอปเรียกใช้ไลบรารีนี้ที่ไหน (อ่านจากซอร์สโค้ดตอนสแกน)
    usage, used = detail.get("usage"), detail.get("usage_of")
    if usage is None or not used:
        return ""
    if not usage:
        return f" ไม่พบโค้ดหรือคำสั่ง (scripts, Procfile, Dockerfile) ที่เรียกใช้ {used}"
    places = ", ".join(f"{u['file']} บรรทัด {u['line']}" for u in usage[:3])
    return f" โค้ดของแอปเรียกใช้ {used} ที่ {places}"


# ไลบรารีด้านความปลอดภัยที่ติดตั้งไว้แต่ไม่ได้ใช้ (เช่น helmet ที่ถูกคอมเมนต์ไว้) ควรเปิดใช้ ไม่ใช่ถอดออก
SECURITY_PACKAGES = {
    "helmet", "csurf", "csrf-sync", "csrf-csrf", "lusca", "express-rate-limit", "rate-limiter-flexible", "hpp",
    "bcrypt", "bcryptjs", "argon2", "express-validator", "validator", "dompurify", "sanitize-html", "xss", "cors",
}


def removable(name: str | None) -> bool:
    return bool(name) and name not in SECURITY_PACKAGES and safe(name)


def top_unused(detail: dict, top: str) -> bool:
    # อ่านโค้ดแล้ว (usage ไม่ใช่ None) และไม่พบการเรียกใช้ไลบรารีตัวบนสุดของเส้นทาง
    return detail.get("usage") == [] and detail.get("usage_of") == top and removable(top)


def library_advice(name, installed, fixed, ecosystem, command, npm_info, place, detail=None):
    detail = detail or {}
    headline = f"อัปเกรด {name} จาก {installed} เป็น {fixed}"
    in_image = f"ไลบรารีของแอปที่อยู่ใน image ที่ {place['root']}/node_modules " if place else ""
    used = usage_text(detail)

    if ecosystem == "npm" and npm_info and npm_info.get("chain") and safe(name, fixed):
        chain, section = npm_info["chain"], npm_info.get("section") or "dependencies"
        dev_note = " เป็นไลบรารีสำหรับพัฒนาเท่านั้น ถ้า build ด้วย --omit=dev จะไม่ติดไปกับแอปตอนรันจริง" if section == "devDependencies" else ""
        if npm_info.get("direct"):
            flag = " --save-dev" if section == "devDependencies" else ""
            where = f"{in_image}ระบุไว้ใน package.json ส่วน \"{section}\"{dev_note}{used}"
            actions = [action(
                "รันคำสั่งนี้ในโฟลเดอร์โปรเจกต์ (แก้ทั้ง package.json และ package-lock.json ให้)",
                f"npm install {name}@{fixed}{flag}",
            )]
            # ไลบรารีที่ติดตั้งไว้แต่โค้ดไม่ได้เรียกใช้ ถอดออกได้เลย ไม่ต้องอัปเกรด
            if detail.get("usage") == [] and section != "devDependencies" and removable(name):
                actions.append(action(
                    f"ไม่พบโค้ดหรือคำสั่งที่เรียกใช้ {name} ถ้าไม่ได้ใช้จริง ถอดออกได้เลยแทนการอัปเกรด "
                    "(ตรวจก่อนว่าไม่ได้ใช้ผ่าน script ใน package.json หรือไฟล์ config)",
                    f"npm uninstall {name}",
                    "workaround",
                ))
            return headline, where, actions
        top, via = chain[0], " → ".join(chain)
        where = f"{in_image}ไม่ได้ระบุใน package.json โดยตรง ถูกดึงเข้ามาผ่าน {via} ({top} อยู่ใน package.json ส่วน \"{section}\"){dev_note}{used}"
        actions = [action(
            f"เพิ่มส่วนนี้ใน package.json (ระดับเดียวกับ \"dependencies\") แล้วรัน npm install เพื่อบังคับให้ใช้ {name} รุ่นที่แก้แล้ว "
            f"ทดสอบแอปหลังแก้ เพราะ {chain[-2]} อาจไม่ได้ออกแบบมาสำหรับรุ่นนี้",
            '"overrides": {\n  "%s": "%s"\n}' % (name, fixed),
        )]
        if safe(top):
            actions.append(action(
                f"หรืออัปเกรด {top} เป็นรุ่นล่าสุด ซึ่งมักใช้ {name} รุ่นใหม่กว่า แล้วสแกนซ้ำเพื่อยืนยัน (อาจเปลี่ยนเวอร์ชันหลักของ {top})",
                f"npm install {top}@latest",
            ))
            if top_unused(detail, top):
                actions.append(action(
                    f"หรือถ้าไม่ได้ใช้ {top} จริง (ไม่พบในโค้ดและคำสั่ง) ถอดออกได้ จะแก้ทุกช่องโหว่ที่มากับ {top} พร้อมกัน",
                    f"npm uninstall {top}",
                    "workaround",
                ))
        return headline, where, actions

    if command:
        text = "รันคำสั่งนี้ในโฟลเดอร์โปรเจกต์"
        if ecosystem == "npm":
            text += ' ถ้าแพ็กเกจไม่ได้ระบุใน package.json โดยตรง ให้กำหนดในส่วน "overrides" ของ package.json แทน'
        return headline, (in_image + used).strip() or None, [action(text, command)]
    return headline, (in_image + used).strip() or None, []


def package_step(location_type: str, location: dict) -> dict | None:
    # คืนขั้นตอนแก้ของแพ็กเกจหนึ่งตัว หรือ None ถ้ายังไม่มีเวอร์ชันแก้ไขและไม่มีทางแก้อื่น
    detail = package_detail(location_type, location)
    name = detail.get("package_name") or detail.get("os_package")
    installed = detail.get("installed_version")
    if not name:
        return None
    fixed = best_fixed_version(installed, detail.get("fixed_version"))
    ecosystem, distro = parse_purl(detail.get("purl"))
    in_image = location_type == "container_image"
    place = image_package_location(detail.get("pkg_path")) if in_image else None
    dockerfile = detail.get("dockerfile") if in_image else None

    if ecosystem in OS_ECOSYSTEMS:
        kind = "os"
    elif place and place["global_tool"]:
        kind = "global_tool"
    else:
        kind = "app_library" if in_image else "library"
    # ไม่มีเวอร์ชันแก้ไข: ส่วนใหญ่ทำได้แค่รอ ยกเว้นแพ็กเกจที่มากับเครื่องมือ ซึ่งลบเครื่องมือทิ้งได้
    if fixed is None and kind != "global_tool":
        return None

    command = None
    template = UPGRADE_COMMANDS.get(ecosystem)
    if fixed and template and safe(name, fixed):
        go_version = fixed if fixed.startswith("v") else f"v{fixed}"
        command = template.format(name=name, version=fixed, go_version=go_version)

    # เปลี่ยนเวอร์ชันหลักของไลบรารี (เช่น 6.x -> 8.x) มักมีการเปลี่ยน API ต้องเตือน
    # แพ็กเกจของระบบปฏิบัติการใช้รูปแบบเวอร์ชันของ distro ตัวเลขแรกไม่ได้แปลว่าเวอร์ชันหลัก
    old, new = version_numbers(installed)[:1], version_numbers(fixed)[:1]
    major_change = kind in ("library", "app_library") and bool(old and new) and old != new

    if kind == "os":
        headline, where, actions = os_package_advice(name, installed, fixed, distro, command, dockerfile)
    elif kind == "global_tool":
        headline, where, actions = global_tool_advice(name, installed, fixed, place, dockerfile)
    else:
        headline, where, actions = library_advice(name, installed, fixed, ecosystem, command, detail.get("npm"), place if in_image else None, detail)

    first = actions[0] if actions else {"text": "", "code": None}
    npm_info = detail.get("npm") or {}
    if kind == "global_tool":
        removing = bool(first.get("code") and first["code"].startswith("RUN rm"))
        plan = {"key": f"tool:{place['global_tool']}",
                "title": f"ลบ {place['global_tool']} ออกจาก Docker image" if removing else f"อัปเดต {place['global_tool']} ใน Docker image",
                "text": first["text"], "code": first.get("code"), "actions": actions, "mode": "options"}
    elif kind == "os":
        text = f"เพิ่มบรรทัดนี้{from_position(dockerfile)} แล้ว build image ใหม่ แก้ทุกแพ็กเกจที่มีรุ่นแก้ไขแล้วพร้อมกัน"
        plan = {"key": f"os:{ecosystem}", "title": "อัปเดตแพ็กเกจระบบปฏิบัติการใน image ทั้งหมดในคำสั่งเดียว",
                "text": text, "code": OS_UPGRADE_ALL.get(ecosystem),
                "actions": [action(text, OS_UPGRADE_ALL.get(ecosystem))], "mode": "steps"}
    elif ecosystem == "npm" and npm_info.get("chain") and not npm_info.get("direct") and safe(name, fixed):
        top = npm_info["chain"][0]
        plan = {"key": f"npm-via:{top}", "title": f"แก้ไลบรารีที่มากับ {top}", "text": "", "code": None,
                "top": top, "packages": {f"{name}@{installed}": fixed}, "top_unused": top_unused(detail, top)}
    else:
        plan = {"key": f"pkg:{name}", "title": headline, "text": first["text"], "code": first.get("code"),
                "actions": actions, "mode": "options"}

    chain = npm_info.get("chain") or []
    return {
        "plan": plan,
        "via": " → ".join(chain) if len(chain) > 1 else None,
        "direct": bool(npm_info.get("direct")),
        "top": chain[0] if chain else None,
        "top_unused": bool(chain) and top_unused(detail, chain[0]),
        "usage_text": usage_text(detail).strip() or None,
        "package": name,
        "installed": installed,
        "fixed": fixed,
        "ecosystem": ecosystem,
        "distro": distro,
        "kind": kind,
        "os_package": kind == "os",
        "in_image": in_image,
        "command": command,
        "major_change": major_change,
        "major_from": old[0] if old else None,
        "major_to": new[0] if new else None,
        "headline": headline,
        "where": where,
        "actions": actions,
        "global_tool": place["global_tool"] if place else None,
        "dockerfile": dockerfile,
    }


# ชื่อเดิมยังใช้ในโค้ดและ test ส่วนอื่น
upgrade_step = package_step


def worst_severity(members) -> str:
    severities = [m.severity_normalized for m in members if m.severity_normalized in SEVERITY_ORDER]
    return min(severities, key=SEVERITY_ORDER.index) if severities else "info"


def merge_same_package(steps: list) -> list:
    # แพ็กเกจเดียวกันที่ติดตั้งอยู่หลายรุ่น (เช่น minimist 0.0.8, 1.2.0, 1.2.5) รวมเป็นขั้นตอนเดียว
    # ไม่อย่างนั้นการ์ดจะซ้ำกันหลายข้อ และ overrides แยกกันจะขัดกันเอง
    groups: dict = {}
    for step in steps:
        key = step["package"] if step["kind"] in ("library", "app_library") and step["ecosystem"] == "npm" else id(step)
        groups.setdefault(key, []).append(step)
    merged = []
    for group in groups.values():
        installs = {(s["installed"], s["fixed"]) for s in group}
        if len(installs) <= 1:
            merged.append(group[0] if len(group) == 1 else dict(group[0], in_image=any(s["in_image"] for s in group)))
            continue
        name = group[0]["package"]
        versions = sorted({s["installed"] for s in group}, key=version_numbers)
        directs = [s for s in group if s.get("direct")]
        indirect = {f"{name}@{s['installed']}": s["fixed"] for s in group if not s.get("direct")}
        vias = list(dict.fromkeys(s["via"] for s in group if s.get("via")))
        tops = list(dict.fromkeys(s["top"] for s in group if s.get("top") and not s.get("direct")))

        where = []
        if directs:
            where.append("ระบุไว้ใน package.json")
        if vias:
            more = f" และอีก {len(vias) - 3} เส้นทาง" if len(vias) > 3 else ""
            where.append("ถูกดึงเข้ามาผ่าน " + "; ".join(vias[:3]) + more)
        usage = next((s["usage_text"] for s in group if s.get("usage_text")), None)
        if usage:
            where.append(usage)

        actions = []
        for s in directs[:1]:
            actions.append(action("รุ่นที่ระบุใน package.json: รันคำสั่งนี้ในโฟลเดอร์โปรเจกต์", f"npm install {name}@{s['fixed']}"))
        if indirect and safe(name):
            lines = override_lines(indirect)
            actions.append(action(
                f"รุ่นที่มากับไลบรารีอื่น: เพิ่มส่วนนี้ใน package.json แล้วรัน npm install (ถ้ามีหลายเวอร์ชันหลัก จะระบุรุ่นที่ติดตั้งอยู่ในชื่อ "
                f"ให้ npm เปลี่ยนเฉพาะรุ่นนั้น ไลบรารีที่ต้องการรุ่นเก่าจะไม่พัง) ตรวจด้วย npm ls {name}",
                '"overrides": {\n' + ",\n".join(lines) + "\n}",
            ))
        unused = [t for t in tops if any(s.get("top") == t and s.get("top_unused") for s in group) and safe(t)]
        if unused:
            actions.append(action(f"หรือถ้าไม่ได้ใช้ {', '.join(unused)} จริง (ไม่พบในโค้ดและคำสั่ง) ถอดออกได้", "npm uninstall " + " ".join(unused), "workaround"))

        changed = next((s for s in group if s["major_change"]), None)
        merged.append(dict(
            group[0],
            headline=f"อัปเกรด {name} ทุกรุ่นที่ติดตั้งอยู่ ({', '.join(versions)})",
            where=" ".join(where) or None,
            actions=actions,
            in_image=any(s["in_image"] for s in group),
            major_change=bool(changed),
            major_from=changed["major_from"] if changed else None,
            major_to=changed["major_to"] if changed else None,
        ))
    return merged


def plan_merge(plans: dict, entry: dict, severity: str) -> None:
    # รวมสิ่งที่ต้องทำซ้ำกันให้เป็นข้อเดียว นับว่าแก้ได้กี่ตำแหน่ง
    key = entry["key"]
    current = plans.get(key)
    if current is None:
        current = dict(entry, count=0, severity=severity, packages=dict(entry.get("packages") or {}))
        plans[key] = current
    current["count"] += 1
    current["packages"].update(entry.get("packages") or {})
    current["top_unused"] = bool(current.get("top_unused")) and bool(entry.get("top_unused"))
    if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(current["severity"]):
        current["severity"] = severity


def override_lines(packages: dict) -> list:
    # packages = {"ชื่อ@รุ่นที่ติดตั้ง": รุ่นที่แก้แล้ว}
    # ถ้าแพ็กเกจเดียวกันมีหลายเวอร์ชันหลักในโปรเจกต์ (เช่น minimatch 3 และ 9) บังคับเป็นรุ่นเดียวจะทำให้ไลบรารีที่ต้องการอีกรุ่นพัง
    # จึงระบุรุ่นที่ติดตั้งอยู่ในชื่อ ("minimatch@3.0.4": "3.1.2") ให้ npm เปลี่ยนเฉพาะรุ่นนั้น
    by_name: dict = {}
    for spec, fixed in packages.items():
        name, _, installed = spec.rpartition("@")
        by_name.setdefault(name, []).append((installed, fixed))
    lines = []
    for name in sorted(by_name):
        versions = by_name[name]
        majors = {version_numbers(fixed)[:1] for _, fixed in versions}
        if len(majors) == 1:
            lines.append(f'  "{name}": "{max((f for _, f in versions), key=version_numbers)}"')
        else:
            for installed, fixed in sorted(versions, key=lambda v: version_numbers(v[0])):
                lines.append(f'  "{name}@{installed}": "{fixed}"')
    return lines


def finalize_plan(entry: dict) -> dict:
    # ไลบรารีหลายตัวที่มากับไลบรารีเดียวกัน แก้ได้ด้วย overrides ก้อนเดียว
    # คำนวณใหม่ทุกครั้งจากข้อมูลที่รวมแล้ว: ถ้ามีตำแหน่งไหนใช้ไลบรารีตัวบนอยู่ ต้องไม่แนะนำให้ถอด
    entry.pop("alt_text", None)
    entry.pop("alt_code", None)
    if entry["key"].startswith("npm-via:"):
        packages = entry.get("packages") or {}
        body = ",\n".join(override_lines(packages))
        entry["code"] = '"overrides": {\n' + body + "\n}"
        names = ", ".join(sorted({spec.rpartition("@")[0] for spec in packages}))
        entry["text"] = (f"{names} ไม่ได้ระบุใน package.json โดยตรง แต่มากับ {entry['top']} "
                         "เพิ่มส่วนนี้ใน package.json (ระดับเดียวกับ \"dependencies\") แล้วรัน npm install "
                         "ตรวจด้วย npm ls ชื่อแพ็กเกจ และทดสอบแอป")
        entry["actions"] = [action(entry["text"], entry["code"])]
        entry["mode"] = "options"
        if entry.get("top_unused") and safe(entry["top"]):
            entry["alt_text"] = (f"ทางที่ง่ายกว่า: ไม่พบโค้ดหรือคำสั่ง (scripts, Procfile, Dockerfile) ที่ใช้ {entry['top']} "
                                 f"ถ้าไม่ได้ใช้จริง ถอดออกได้ แก้ทั้ง {entry['count']} ตำแหน่งในครั้งเดียว")
            entry["alt_code"] = f"npm uninstall {entry['top']}"
            entry["actions"].insert(0, action(entry["alt_text"], entry["alt_code"]))
    return entry


def rule_for(f) -> dict | None:
    detail = package_detail(f.location_type, f.location or {})
    hints = detail.get("app_hints")
    rule_id = getattr(f, "tool_rule_id", None)
    if f.location_type == "http_endpoint":
        if str(rule_id or "") in ZAP_INFORMATIONAL:
            return None
        return zap_rule(rule_id, detail, hints)
    if f.location_type == "code":
        return semgrep_rule(rule_id, detail.get("snippet"), hints)
    return None


def build_fix(members, cwe_label: str | None = None, cwe_advice: str | None = None) -> dict:
    # members = finding ทุกตำแหน่งของช่องโหว่ชนิดเดียวกัน
    members = list(members)
    severity = worst_severity(members)
    steps, seen, no_fix = [], set(), []
    code_fixes, snippets = [], []
    plans: dict = {}
    tool_advice = None
    kinds = set()
    has_own_code = has_image = False
    dockerfile = None

    for f in members:
        location_type, location = f.location_type, f.location or {}
        detail = package_detail(location_type, location)
        if location_type in ("dependency", "container_image"):
            has_image = has_image or location_type == "container_image"
            step = package_step(location_type, location)
            if step is None:
                name = detail.get("package_name") or detail.get("os_package")
                ecosystem, _ = parse_purl(detail.get("purl"))
                kinds.add("os" if ecosystem in OS_ECOSYSTEMS else "library")
                if name and name not in no_fix:
                    no_fix.append(name)
                continue
            kinds.add(step["kind"])
            dockerfile = dockerfile or step["dockerfile"]
            plan_merge(plans, step["plan"], severity)
            key = (step["package"], step["installed"], step["fixed"], step["in_image"], step["kind"])
            if key not in seen:
                seen.add(key)
                steps.append(step)
        else:
            has_own_code = True
            found = rule_for(f)
            if found:
                plan_merge(plans, {"key": found["key"], "title": found["title"],
                                   "text": found["actions"][0]["text"], "code": next((a["code"] for a in found["actions"] if a["code"]), None),
                                   "actions": found["actions"], "mode": "steps"}, severity)
                if found["key"] not in {c["key"] for c in code_fixes}:
                    code_fixes.append(found)
            if location_type == "code" and detail.get("snippet") and len(snippets) < 3:
                snippets.append({"file": detail.get("file_path"), "lines": detail["snippet"]})
        if f.remediation and tool_advice is None:
            tool_advice = f.remediation

    notes = []
    if "os" in kinds or "global_tool" in kinds:
        where = f" (ตอนนี้คือ {dockerfile['from_image']} ที่ Dockerfile บรรทัด {dockerfile['from_line']})" if dockerfile else ""
        notes.append(f"อีกทางที่มักแก้ได้หลายรายการพร้อมกัน: เปลี่ยน base image{where} เป็น tag รุ่นใหม่ที่ยังได้รับอัปเดตความปลอดภัย")
    if has_image:
        notes.append("หลังแก้แล้วต้อง build Docker image ใหม่และ deploy image ใหม่ ช่องโหว่จึงจะหายจริง")
    if no_fix:
        if kinds <= {"os"}:
            notes.append("แพ็กเกจที่ยังไม่มีเวอร์ชันแก้ไข: ถ้าแอปไม่ได้ใช้ ให้ถอดออกจาก image หรือใช้ base image ขนาดเล็ก (เช่น slim, distroless) ที่ไม่มีแพ็กเกจนี้")
        else:
            notes.append("แพ็กเกจที่ยังไม่มีเวอร์ชันแก้ไข: ติดตามประกาศของผู้พัฒนา พิจารณาเปลี่ยนไปใช้ไลบรารีอื่น และลดความเสี่ยงตามแนวทางด้านล่างระหว่างรอ")

    # คำแนะนำตาม CWE เขียนสำหรับคนที่ควบคุมโค้ดส่วนนั้นได้ ใช้ได้กับโค้ดของแอปเองและไลบรารีที่แอปเรียกใช้
    # แต่ถ้าเป็นแพ็กเกจของระบบปฏิบัติการ (zlib, openssl) หรือของเครื่องมือใน base image (npm)
    # ผู้ใช้แก้โค้ดส่วนนั้นไม่ได้ คำแนะนำแบบ "ตรวจขนาดบัฟเฟอร์" จะทำให้เข้าใจผิด จึงไม่แสดง
    uses_library = bool(kinds & {"library", "app_library"})
    general_advice = cwe_advice if (has_own_code or uses_library) else None
    # มีวิธีแก้เฉพาะจากกฎแล้ว คำแนะนำทั่วไปจะซ้ำและทำให้รายงานยาวโดยไม่จำเป็น
    if code_fixes:
        general_advice = None
        tool_advice = None
    cwe = f" {cwe_label}" if cwe_label else "ช่องโหว่ชนิดนี้"
    general_label = f"แนวทางแก้ทั่วไปของ{cwe}" if has_own_code else f"ถ้ายังอัปเกรดไม่ได้: แนวทางลดความเสี่ยงทั่วไปของ{cwe}"

    info_only = severity == "info"
    return {
        "info_only": info_only,
        "upgrades": merge_same_package(steps)[:MAX_ITEMS],
        "upgrade_count": len(merge_same_package(steps)),
        "no_fix_packages": no_fix[:MAX_ITEMS],
        "no_fix_count": len(no_fix),
        "code_fixes": code_fixes,
        "snippets": snippets,
        "tool_advice": tool_advice,
        "general_advice": general_advice,
        "general_label": general_label,
        "notes": notes,
        "plan": [] if info_only else [finalize_plan(entry) for entry in plans.values()],
    }


def merge_plans(fixes, limit: int = 30) -> tuple[list, int]:
    # รวม "สิ่งที่ต้องทำ" ของทุกช่องโหว่ เรียงจากร้ายแรงที่สุดแล้วแก้ได้มากที่สุด
    merged: dict = {}
    for fix in fixes:
        for entry in fix.get("plan") or []:
            current = merged.get(entry["key"])
            if current is None:
                merged[entry["key"]] = dict(entry, packages=dict(entry.get("packages") or {}))
                continue
            current["count"] += entry["count"]
            current["packages"].update(entry.get("packages") or {})
            current["top_unused"] = bool(current.get("top_unused")) and bool(entry.get("top_unused"))
            if SEVERITY_ORDER.index(entry["severity"]) < SEVERITY_ORDER.index(current["severity"]):
                current["severity"] = entry["severity"]
    items = [finalize_plan(entry) for entry in merged.values()]
    items.sort(key=lambda e: (SEVERITY_ORDER.index(e["severity"]), -e["count"], e["title"]))
    return items[:limit], len(items)


def short_text(text: str | None, limit: int = 360) -> str | None:
    # ตัดคำอธิบายยาว ๆ ให้พอดีกับการ์ดในรายงาน ตัดที่ช่องว่างเพื่อไม่ให้คำขาดกลาง
    if not text:
        return None
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text.rfind(" ", 0, limit)
    return text[: cut if cut > limit // 2 else limit].rstrip(" ,.;:") + "…"
