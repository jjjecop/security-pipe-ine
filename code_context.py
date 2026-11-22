# อ่านโค้ดของโปรเจกต์ที่ถูกสแกน (ตอนสแกน) เพื่อให้วิธีแก้บอกได้ว่าต้องแก้ไฟล์ไหน บรรทัดไหน
# - บรรทัดโค้ดจริงของจุดที่ Semgrep เจอ
# - แอปเรียกใช้ไลบรารีแต่ละตัวที่ไฟล์ไหน
# - โครงสร้างของแอป Express: สร้าง app ที่ไหน ตั้งค่า session ที่ไหน ใช้ helmet แล้วหรือยัง
# อ่านอย่างเดียว ไม่แก้ไฟล์ของโปรเจกต์
import os
import re

SOURCE_EXTENSIONS = (".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx")
TEMPLATE_EXTENSIONS = (".ejs",)
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "coverage", "vendor", ".next", "bower_components", "test", "tests", "__tests__"}
MAX_FILES = 3000
MAX_FILE_BYTES = 300_000
MAX_LOCATIONS = 5
MAX_CODE_CHARS = 160

# ไฟล์ที่เรียกใช้เครื่องมือผ่านบรรทัดคำสั่ง ไม่ใช่ require เช่น "forever -m 5 server.js" ใน Procfile
COMMAND_FILES = ("Procfile", "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Makefile")

IMPORT_RE = re.compile(r"""(?:\brequire\(\s*|\bfrom\s+|\bimport\s+|\bimport\(\s*)(['"])([^'"\n]+)\1""")


def strip_js_comments(text: str) -> str:
    # แทนคอมเมนต์ด้วยช่องว่าง (เก็บการขึ้นบรรทัดไว้ เลขบรรทัดจึงไม่เลื่อน)
    # ต้องทำเพราะโค้ดที่ถูกคอมเมนต์ไว้ เช่น // app.use(helmet()) ไม่ได้ทำงานจริง
    out, i, n = [], 0, len(text)
    quote = None
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
        elif ch in "'\"`":
            quote = ch
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("".join(c if c == "\n" else " " for c in text[i:end]))
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def package_of(specifier: str) -> str | None:
    # "lodash/fp" -> "lodash", "@scope/pkg/sub" -> "@scope/pkg", "./db" -> None
    if not specifier or specifier.startswith((".", "/", "node:")):
        return None
    parts = specifier.split("/")
    if specifier.startswith("@"):
        return "/".join(parts[:2]) if len(parts) >= 2 else None
    return parts[0]


def short_code(line: str) -> str:
    line = line.strip()
    return line if len(line) <= MAX_CODE_CHARS else line[: MAX_CODE_CHARS - 1] + "…"


def location(file: str, number: int, line: str) -> dict:
    return {"file": file, "line": number, "code": short_code(line)}


class RepoContext:
    # อ่านไฟล์ครั้งเดียวต่อการสแกนหนึ่งรอบ แล้วใช้ร่วมกันทุกเครื่องมือ
    def __init__(self, repo_path: str | None):
        self.repo_path = os.path.realpath(repo_path) if repo_path else None
        self._files = None
        self._imports = None
        self._hints = None

    def files(self) -> dict:
        # {"server.js": (บรรทัดจริง, บรรทัดที่ลบคอมเมนต์แล้ว)}
        if self._files is not None:
            return self._files
        self._files = {}
        if not self.repo_path or not os.path.isdir(self.repo_path):
            return self._files
        for root, dirs, names in os.walk(self.repo_path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for name in sorted(names):
                if not name.endswith(SOURCE_EXTENSIONS + TEMPLATE_EXTENSIONS) or name.endswith(".min.js"):
                    continue
                path = os.path.join(root, name)
                try:
                    if os.path.getsize(path) > MAX_FILE_BYTES:
                        continue
                    with open(path, encoding="utf-8") as f:
                        text = f.read()
                except (OSError, UnicodeDecodeError):
                    continue
                rel = os.path.relpath(path, self.repo_path).replace(os.sep, "/")
                stripped = strip_js_comments(text) if name.endswith(SOURCE_EXTENSIONS) else text
                self._files[rel] = (text.splitlines(), stripped.splitlines())
                if len(self._files) >= MAX_FILES:
                    return self._files
        return self._files

    def source_lines(self):
        for rel, (raw, stripped) in self.files().items():
            if rel.endswith(SOURCE_EXTENSIONS):
                for index, line in enumerate(stripped):
                    yield rel, index + 1, raw[index] if index < len(raw) else line, line

    def imports(self) -> dict:
        if self._imports is None:
            self._imports = {}
            for rel, number, raw, line in self.source_lines():
                for match in IMPORT_RE.finditer(line):
                    package = package_of(match.group(2))
                    if package:
                        found = self._imports.setdefault(package, [])
                        if len(found) < MAX_LOCATIONS:
                            found.append(location(rel, number, raw))
        return self._imports

    def command_usage(self, package: str) -> list:
        # หาชื่อแพ็กเกจใน scripts ของ package.json และไฟล์ที่รันคำสั่ง (Procfile, Dockerfile, ...)
        # ชื่อสั้นมาก (เช่น "i") จะตรงกับคำอื่นมั่ว จึงไม่ค้น
        if not self.repo_path or len(package) < 3:
            return []
        # รับแบบมี path นำหน้าด้วย เช่น ./node_modules/.bin/forever
        word = re.compile(r"(?<![\w@.-])" + re.escape(package) + r"(?![\w-])")
        found = []
        names = ["package.json"] + list(COMMAND_FILES)
        for name in names:
            try:
                with open(os.path.join(self.repo_path, name), encoding="utf-8") as f:
                    lines = f.read().splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            in_scripts = name != "package.json"
            for number, line in enumerate(lines, start=1):
                if name == "package.json":
                    # นับเฉพาะในส่วน "scripts" ไม่นับรายการ dependencies
                    if re.match(r'\s*"scripts"\s*:', line):
                        in_scripts = True
                        continue
                    if in_scripts and re.match(r"\s*}", line):
                        in_scripts = False
                if in_scripts and word.search(line) and len(found) < MAX_LOCATIONS:
                    found.append(location(name, number, line))
        return found

    def usage(self, package: str) -> list | None:
        # None = ไม่ได้อ่านโค้ด (ไม่มีโฟลเดอร์ซอร์สโค้ด), [] = อ่านแล้วแต่ไม่พบการเรียกใช้
        if not self.files():
            return None
        return (self.imports().get(package, []) + self.command_usage(package))[:MAX_LOCATIONS]

    def snippet(self, file_path: str | None, start: int | None, end: int | None = None, limit: int = 4) -> list | None:
        # บรรทัดโค้ดจริงตรงจุดที่ Semgrep เจอ (Semgrep แบบไม่ login ไม่ส่งโค้ดมาให้)
        if not self.repo_path or not file_path or not start:
            return None
        path = os.path.realpath(os.path.join(self.repo_path, file_path))
        # path มาจากผลสแกน ตรวจว่ายังอยู่ในโฟลเดอร์โปรเจกต์ ไม่อ่านไฟล์นอกโฟลเดอร์
        if os.path.commonpath([path, self.repo_path]) != self.repo_path:
            return None
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except (OSError, UnicodeDecodeError):
            return None
        last = min(end or start, start + limit - 1, len(lines))
        return [{"line": n, "code": lines[n - 1].rstrip()[:200]} for n in range(start, last + 1)]

    def hints(self) -> dict | None:
        # โครงสร้างของแอปที่วิธีแก้ต้องใช้อ้างอิงตำแหน่ง
        if self._hints is not None:
            return self._hints or None
        hints = {}
        imports = self.imports()

        def first(pattern, key):
            regex = re.compile(pattern)
            for rel, number, raw, line in self.source_lines():
                match = regex.search(line)
                if match:
                    hints[key] = location(rel, number, raw)
                    return match
            return None

        app = first(r"\b([A-Za-z_$][\w$]*)\s*=\s*express\s*\(\s*\)", "express_app")
        if app:
            hints["app_var"] = app.group(1)
        if app or "express" in imports:
            hints["framework"] = "express"
        if "express-session" in imports or "cookie-session" in imports:
            first(r"\b(session|cookieSession)\s*\(\s*\{", "session")
        first(r"\bhelmet\s*[(.]", "helmet")
        first(r"""disable\(\s*['"]x-powered-by""", "powered_by_off")
        first(r"\(\s*err\s*,\s*req\s*,\s*res\s*,\s*next\s*\)", "error_handler")
        first(r"(?i)\bcsrf|\bcsurf", "csrf")
        field = re.compile(r"req\.body\.([A-Za-z_$]*csrf[A-Za-z_$]*)", re.I)
        local = re.compile(r"res\.locals\.([A-Za-z_$]*csrf[A-Za-z_$]*)", re.I)
        # ค่าจากผู้ใช้เป็นจุดเริ่มของปลายทาง (เช่น res.redirect(req.query.next)) ถ้ามี path คงที่นำหน้า
        # อย่าง res.redirect("/posts/" + req.params.id) จะพาไปนอกเว็บไม่ได้ จึงไม่นับ
        redirect = re.compile(r"\.redirect\(\s*(?:\d+\s*,\s*)?req\.(query|body|params)\b")
        redirects = []
        for rel, number, raw, line in self.source_lines():
            if "csrf_field" not in hints and (m := field.search(line)):
                hints["csrf_field"] = m.group(1)
            if "csrf_local" not in hints and (m := local.search(line)):
                hints["csrf_local"] = m.group(1)
            if redirect.search(line) and len(redirects) < MAX_LOCATIONS:
                redirects.append(location(rel, number, raw))
        if redirects:
            hints["redirects"] = redirects

        # <%- %> ใน EJS แสดงค่าแบบไม่ escape ถ้าเป็นข้อมูลจากผู้ใช้จะเกิด XSS
        unescaped = []
        for rel, (raw, _) in self.files().items():
            if rel.endswith(TEMPLATE_EXTENSIONS):
                for index, line in enumerate(raw):
                    if "<%-" in line and not re.search(r"<%-\s*include\b", line) and len(unescaped) < MAX_LOCATIONS:
                        unescaped.append(location(rel, index + 1, line))
        if unescaped:
            hints["ejs_unescaped"] = unescaped

        self._hints = hints
        return hints or None
