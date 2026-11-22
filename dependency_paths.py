# หาว่าแพ็กเกจที่มีช่องโหว่มาจากไหน เพื่อบอกวิธีแก้ได้ตรงจุด
# - package-lock.json: เป็นไลบรารีที่ระบุใน package.json เอง หรือถูกไลบรารีอื่นดึงเข้ามา (ผ่านตัวไหน)
# - PkgPath จาก Trivy: แพ็กเกจใน image เป็นของแอป หรือมากับเครื่องมือของ base image (เช่น npm)
# - Dockerfile: base image อยู่บรรทัดไหน และแอปเริ่มด้วยคำสั่งอะไร
import json
import os
import re

ROOT_SECTIONS = ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies")
CHILD_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")
# โฟลเดอร์ที่ npm ติดตั้งเครื่องมือแบบ global ใน image ของ Node.js
GLOBAL_MODULE_ROOTS = ("/usr/local/lib", "/usr/lib", "/opt/yarn")


def load_npm_lock(repo_path: str | None) -> dict | None:
    # รองรับ lockfile เวอร์ชัน 2 และ 3 (npm 7 ขึ้นไป) ซึ่งมีส่วน "packages"
    if not repo_path:
        return None
    path = os.path.join(repo_path, "package-lock.json")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    packages = data.get("packages")
    return packages if isinstance(packages, dict) else None


def name_from_key(key: str) -> str:
    # "node_modules/a/node_modules/@scope/b" -> "@scope/b"
    return key.rsplit("node_modules/", 1)[-1]


def resolve(packages: dict, parent_key: str, dep_name: str) -> str | None:
    # หาว่า require(dep_name) จากแพ็กเกจ parent_key จะได้ตัวไหน ตามกติกาของ Node.js
    # ดูใน node_modules ของตัวเองก่อน แล้วไล่ขึ้นไปโฟลเดอร์แม่จนถึงระดับบนสุด
    base = parent_key
    while True:
        candidate = f"{base}/node_modules/{dep_name}" if base else f"node_modules/{dep_name}"
        if candidate in packages:
            return candidate
        if not base:
            return None
        base = base[: base.rfind("node_modules/")].rstrip("/")


def npm_dependency_info(packages: dict | None, name: str, version: str | None) -> dict | None:
    # คืน {"direct", "section", "chain", "dev"} chain คือเส้นทางจากไลบรารีใน package.json ไปถึงแพ็กเกจนี้
    if not packages or not name:
        return None
    targets = {
        key for key, meta in packages.items()
        if key and name_from_key(key) == name and (version is None or (meta or {}).get("version") == version)
    }
    if not targets:
        return None

    root = packages.get("", {}) or {}
    # หาเส้นทางจากไลบรารีที่ใช้ตอนรันจริงก่อน ถ้าไม่เจอจึงหาจาก devDependencies
    # ไม่อย่างนั้นแพ็กเกจที่ใช้ทั้งสองแบบอาจถูกรายงานว่ามาจากเครื่องมือพัฒนา
    for sections in (("dependencies", "optionalDependencies", "peerDependencies"), ("devDependencies",)):
        found = shortest_chain(packages, root, sections, targets)
        if found:
            chain, section, key = found
            return {
                "direct": len(chain) == 1,
                "section": section,
                "chain": chain,
                "dev": bool((packages.get(key) or {}).get("dev")),
            }
    return None


def shortest_chain(packages: dict, root: dict, sections, targets: set):
    queue, parent, section_of = [], {}, {}
    for section in sections:
        for dep in root.get(section) or {}:
            key = resolve(packages, "", dep)
            if key and key not in parent:
                parent[key] = None
                section_of[key] = section
                queue.append(key)

    # BFS ได้เส้นทางที่สั้นที่สุดก่อน ซึ่งอ่านเข้าใจง่ายที่สุด
    index = 0
    while index < len(queue):
        key = queue[index]
        index += 1
        if key in targets:
            chain, top = [], key
            while True:
                chain.append(name_from_key(top))
                if parent[top] is None:
                    break
                top = parent[top]
            chain.reverse()
            return chain, section_of[top], key
        meta = packages.get(key) or {}
        for section in CHILD_SECTIONS:
            for dep in meta.get(section) or {}:
                child = resolve(packages, key, dep)
                if child and child not in parent:
                    parent[child] = key
                    queue.append(child)
    return None


def image_package_location(pkg_path: str | None) -> dict | None:
    # "usr/local/lib/node_modules/npm/node_modules/ip-address/package.json"
    # -> {"root": "/usr/local/lib", "chain": ["npm", "ip-address"], "global_tool": "npm"}
    if not pkg_path or "node_modules/" not in pkg_path:
        return None
    path = re.sub(r"/package\.json$", "", pkg_path.replace("\\", "/").lstrip("/"))
    prefix, _, rest = path.partition("node_modules/")
    chain = [part.strip("/") for part in rest.split("/node_modules/") if part.strip("/")]
    root = "/" + prefix.rstrip("/")
    return {
        "root": root,
        "chain": chain,
        "global_tool": chain[0] if root in GLOBAL_MODULE_ROOTS and chain else None,
    }


def logical_lines(text: str):
    # รวมบรรทัดที่ต่อด้วย \ เป็นคำสั่งเดียว แต่จำเลขบรรทัดแรกไว้
    start, buffer = None, []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if start is None:
            if not stripped or stripped.startswith("#"):
                continue
            start = number
        buffer.append(stripped.rstrip("\\").strip())
        if not stripped.endswith("\\"):
            yield start, " ".join(part for part in buffer if part)
            start, buffer = None, []
    if buffer:
        yield start, " ".join(buffer)


def read_dockerfile(repo_path: str | None) -> dict | None:
    if not repo_path:
        return None
    try:
        with open(os.path.join(repo_path, "Dockerfile"), encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return None

    info = None
    for number, line in logical_lines(text):
        instruction, _, args = line.partition(" ")
        instruction = instruction.upper()
        if instruction == "FROM":
            # เริ่ม stage ใหม่ ข้อมูลของ stage ก่อนหน้าไม่ใช่ของ image สุดท้าย
            image = args.split()
            image = [part for part in image if not part.startswith("--")]
            info = {
                "file": "Dockerfile",
                "from_line": number,
                "from_image": image[0] if image else args,
                "cmd_line": None,
                "cmd": None,
                "npm_run_line": None,
                "user_line": None,
            }
        elif info is None:
            continue
        elif instruction in ("CMD", "ENTRYPOINT"):
            info["cmd_line"] = number
            info["cmd"] = args.strip()
        elif instruction == "RUN" and re.search(r"\b(npm|npx)\b", args):
            # บรรทัดสุดท้ายที่ใช้ npm ติดตั้งไลบรารี ถ้าจะลบ npm ต้องลบหลังบรรทัดนี้
            info["npm_run_line"] = number
        elif instruction == "USER" and info["user_line"] is None:
            # หลังบรรทัด USER คำสั่ง RUN จะไม่ใช่ root ลบไฟล์ของระบบไม่ได้
            info["user_line"] = number
    if info is None:
        return None
    # None = ไม่รู้ (Dockerfile ไม่ได้กำหนด CMD จึงใช้ของ base image)
    if info["cmd"] is None:
        info["runs_with_npm"] = None
    else:
        words = re.findall(r"[A-Za-z0-9_./-]+", info["cmd"])
        info["runs_with_npm"] = any(word in ("npm", "npx", "yarn", "pnpm") for word in words)
    return info
