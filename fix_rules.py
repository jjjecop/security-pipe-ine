# กฎวิธีแก้แบบไม่ต้องอัปเกรด สำหรับการแจ้งเตือนของ ZAP และกฎของ Semgrep ที่พบบ่อย
# ใช้ข้อมูลจากโค้ดจริงของโปรเจกต์ (code_context.py) เพื่อบอกไฟล์และบรรทัดที่ต้องแก้
# ทุกกฎคืน {"key", "title", "actions": [{"text", "code"}]} key ใช้รวมรายการในหน้า "แผนการแก้"
import re

# การแจ้งเตือนของ ZAP ที่เป็นข้อมูลเฉย ๆ ไม่ต้องแก้
ZAP_INFORMATIONAL = {"10027", "10049", "10096", "10109", "10111", "10112", "10015", "10024", "10050"}

# header ที่ helmet ตั้งให้อัตโนมัติ: pluginid -> (ชื่อ header, ค่าที่แนะนำ, ตัวเลือกของ helmet ที่คุมเรื่องนี้)
HELMET_HEADERS = {
    "10038": ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'; form-action 'self'", "contentSecurityPolicy"),
    "10020": ("X-Frame-Options", "SAMEORIGIN", "frameguard"),
    "10021": ("X-Content-Type-Options", "nosniff", "noSniff"),
    "10035": ("Strict-Transport-Security", "max-age=31536000; includeSubDomains", "hsts"),
    "90004": ("Cross-Origin-Resource-Policy", "same-origin", "crossOriginResourcePolicy"),
}
COOKIE_ALERTS = {"10010": "httpOnly", "10011": "secure", "10054": "sameSite"}
SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_$][\w$]{0,40}$")


def act(text: str, code: str | None = None) -> dict:
    return {"text": text, "code": code}


def at(loc: dict | None) -> str:
    return f"{loc['file']} บรรทัด {loc['line']}" if loc else ""


def after_app(hints: dict) -> str:
    loc = hints.get("express_app")
    return f"ต่อจาก {at(loc)} ({loc['code']})" if loc else "ต่อจากบรรทัดที่สร้าง app ด้วย express()"


def app_var(hints: dict) -> str:
    name = hints.get("app_var") or "app"
    return name if SAFE_IDENTIFIER.match(name) else "app"


def rule(key: str, title: str, actions: list) -> dict:
    return {"key": key, "title": title, "actions": actions}


# ---------- กฎที่ใช้ร่วมกันระหว่าง ZAP และ Semgrep ----------

def session_cookie_rule(hints: dict, focus: str | None = None) -> dict:
    session = hints.get("session")
    where = f"ในส่วน cookie ของ session({{...}}) ที่ {at(session)}" if session else "ในการตั้งค่า express-session (session({ ... }))"
    focus_text = {"httpOnly": "ให้ JavaScript ในหน้าเว็บอ่าน cookie ไม่ได้", "secure": "ส่ง cookie เฉพาะผ่าน HTTPS",
                  "sameSite": "ไม่ส่ง cookie ไปกับคำขอที่มาจากเว็บอื่น (ช่วยกัน CSRF)"}.get(focus)
    lead = f"ตั้งค่า cookie {focus}: {focus_text} " if focus_text else ""
    return rule("session-cookie", "ตั้งค่า cookie ของ session ให้ปลอดภัย", [
        act(f"{lead}แก้{where} ให้มีค่าเหล่านี้ (เก็บค่าอื่นที่มีอยู่ไว้เหมือนเดิม)",
            'cookie: {\n  httpOnly: true,\n  secure: true,      // ต้องเป็น HTTPS\n  sameSite: "lax",\n  maxAge: 1000 * 60 * 60   // 1 ชั่วโมง\n}'),
        act('ถ้าเว็บอยู่หลัง reverse proxy ที่ทำ HTTPS ให้ (เช่น nginx) ต้องเพิ่มบรรทัดนี้ด้วย ไม่อย่างนั้น cookie แบบ secure จะไม่ถูกส่ง',
            f'{app_var(hints)}.set("trust proxy", 1);'),
    ])


def csrf_rule(hints: dict) -> dict:
    if hints.get("csrf"):
        field = hints.get("csrf_field") or "_csrf"
        local = hints.get("csrf_local") or "csrfToken"
        field = field if SAFE_IDENTIFIER.match(field) else "_csrf"
        local = local if SAFE_IDENTIFIER.match(local) else "csrfToken"
        return rule("csrf-form", "ใส่ CSRF token ในฟอร์มที่ยังไม่มี", [
            act(f"แอปมีการตรวจ CSRF แล้วที่ {at(hints['csrf'])} แต่ฟอร์มที่ ZAP เจอไม่ได้ส่ง token มา "
                f"เพิ่มบรรทัดนี้ในทุก <form method=\"post\"> ของหน้านั้น (ชื่อ field ตรงกับที่โค้ดอ่านจาก req.body.{field})",
                f'<input type="hidden" name="{field}" value="<%= {local} %>">'),
        ])
    return rule("csrf", "เพิ่มการป้องกัน CSRF", [
        act("ลดความเสี่ยงได้ทันที: ตั้ง sameSite ของ session cookie (ดูข้อ \"ตั้งค่า cookie ของ session\") เบราว์เซอร์จะไม่ส่ง cookie ไปกับฟอร์มที่มาจากเว็บอื่น",
            'sameSite: "lax"'),
        act(f"ป้องกันเต็มรูปแบบ: ใช้ middleware แบบ synchronizer token (csurf เลิกพัฒนาแล้ว ให้ใช้ตัวที่ยังดูแลอยู่ เช่น csrf-sync) "
            f"เพิ่ม{after_app(hints)} แล้วใส่ token เป็น hidden input ในทุกฟอร์มที่ใช้ POST"),
    ])


def open_redirect_rule(hints: dict, param: str | None = None) -> dict:
    param = param if param and SAFE_IDENTIFIER.match(param) else "next"
    found = hints.get("redirects") or []
    where = "จุดที่ส่งค่าจากผู้ใช้เข้า res.redirect: " + ", ".join(f"{at(r)} ({r['code']})" for r in found) if found else \
        f"หาจุดที่ใช้ res.redirect กับค่า {param} ที่มาจากผู้ใช้"
    return rule("open-redirect", "ตรวจปลายทางก่อน redirect", [
        act(f"{where} แก้ให้รับเฉพาะ path ภายในเว็บ",
            f'const target = String(req.query.{param} || "/");\n'
            '// รับเฉพาะ path ในเว็บเดียวกัน เช่น /posts/1 ไม่รับ //evil.com, /\\evil.com หรือ http://...\n'
            'const safe = target.startsWith("/") && !target.startsWith("//") && !target.startsWith("/\\\\") ? target : "/";\n'
            'res.redirect(safe);'),
    ])


def ejs_xss_rule(hints: dict) -> dict | None:
    found = hints.get("ejs_unescaped")
    if not found:
        return None
    return rule("ejs-unescaped", "แสดงข้อมูลใน template แบบ escape", [
        act("<%- %> แสดงค่าโดยไม่ escape ถ้าค่ามาจากผู้ใช้จะถูกฝัง script ได้ (XSS) เปลี่ยนเป็น <%= %> ที่: "
            + ", ".join(f"{at(r)} ({r['code']})" for r in found)
            + " ถ้าตั้งใจให้แสดง HTML จริง ต้องกรอง HTML ฝั่งเซิร์ฟเวอร์ก่อน (เช่นด้วย sanitize-html)",
            "<%= ค่า %>   แทน   <%- ค่า %>"),
    ])


def error_rule(hints: dict) -> dict:
    handler = hints.get("error_handler")
    if handler:
        return rule("error-detail", "ไม่ส่งรายละเอียด error ให้ผู้ใช้", [
            act(f"แอปมี error handler แล้วที่ {at(handler)} ตรวจว่าไม่ได้ส่ง err.message หรือ err.stack กลับไปในหน้าเว็บ "
                "และรันด้วย NODE_ENV=production (Express จะไม่แสดง stack trace)", "NODE_ENV=production"),
        ])
    return rule("error-detail", "ไม่ส่งรายละเอียด error ให้ผู้ใช้", [
        act(f"เพิ่ม error handler นี้เป็น app.use ตัวสุดท้าย (หลัง route ทั้งหมด) และรันด้วย NODE_ENV=production",
            f'{app_var(hints)}.use((err, req, res, next) => {{\n  console.error(err);\n  res.status(500).send("เกิดข้อผิดพลาด กรุณาลองใหม่");\n}});'),
    ])


# ---------- ZAP ----------

def helmet_rule(plugin_id: str, hints: dict) -> dict:
    header, value, option = HELMET_HEADERS[plugin_id]
    helmet = hints.get("helmet")
    var = app_var(hints)
    if helmet:
        return rule(f"helmet-check:{header}", f"ตรวจว่า header {header} ถูกส่งจริง", [
            act(f"โค้ดเรียก helmet แล้วที่ {at(helmet)} แต่ ZAP ยังไม่พบ header {header} ที่ URL ที่ระบุ ตรวจ 3 จุด: "
                f"(1) route หรือ express.static ที่ประกาศก่อนบรรทัดนี้จะไม่ได้ header ให้ย้าย app.use(helmet(...)) ขึ้นไปไว้ก่อน "
                f"(2) ตัวเลือก {option}: false ใน helmet(...) จะปิด header นี้ "
                f"(3) Docker image ที่สแกน build จากโค้ดล่าสุดหรือไม่"),
        ])
    actions = [
        act("ติดตั้ง helmet ในโฟลเดอร์โปรเจกต์ (ตั้ง security header ที่จำเป็นให้ครบในครั้งเดียว)", "npm install helmet"),
        act(f"เพิ่ม 2 บรรทัดนี้{after_app(hints)} ให้อยู่ก่อน app.use อื่นทั้งหมด",
            f'const helmet = require("helmet");\n{var}.use(helmet());'),
    ]
    if plugin_id == "10038":
        actions.append(act("helmet ตั้ง Content-Security-Policy แบบเข้มงวดเป็นค่าเริ่มต้น ถ้าหน้าเว็บใช้ inline script "
                           "หรือโหลด script/CSS จากโดเมนอื่น ต้องเพิ่มโดเมนนั้นในตัวเลือก contentSecurityPolicy ไม่อย่างนั้นหน้าเว็บจะแสดงผลผิด ทดสอบทุกหน้าหลังเพิ่ม"))
    return rule("helmet", "เพิ่ม security header ด้วย helmet", actions)


def header_rule_generic(plugin_id: str) -> dict:
    header, value, _ = HELMET_HEADERS[plugin_id]
    return rule(f"header:{header}", f"ตั้ง header {header}", [
        act("ตั้งให้ web server หรือ reverse proxy ส่ง header นี้ในทุก response ตัวอย่างสำหรับ nginx:",
            f'add_header {header} "{value}" always;'),
    ])


def zap_rule(plugin_id: str | None, detail: dict, hints: dict | None) -> dict | None:
    plugin_id = str(plugin_id or "")
    hints = hints or {}
    express = hints.get("framework") == "express"

    if plugin_id in HELMET_HEADERS:
        return helmet_rule(plugin_id, hints) if express else header_rule_generic(plugin_id)
    if plugin_id == "10055":
        if express and hints.get("helmet"):
            return rule("csp-directives", "เพิ่ม directive ที่ขาดใน Content-Security-Policy", [
                act(f"เพิ่ม directives นี้ในตัวเลือก contentSecurityPolicy ของ helmet ที่ {at(hints['helmet'])} "
                    "(helmet จะรวมกับค่าเริ่มต้นให้)",
                    'contentSecurityPolicy: {\n  directives: {\n    "frame-ancestors": ["\'self\'"],\n    "form-action": ["\'self\'"]\n  }\n}'),
            ])
        return helmet_rule("10038", hints) if express else header_rule_generic("10038")
    if plugin_id == "10037":
        if not express:
            return rule("x-powered-by", "ซ่อน header X-Powered-By", [act("ปิด header X-Powered-By ที่ web server หรือ framework ที่ใช้")])
        off = hints.get("powered_by_off")
        if off:
            return rule("x-powered-by-check", "ตรวจว่า X-Powered-By ถูกปิดจริง", [
                act(f"โค้ดปิด X-Powered-By แล้วที่ {at(off)} แต่ ZAP ยังพบ ตรวจว่า Docker image ที่สแกน build จากโค้ดล่าสุด "
                    "และไม่มี reverse proxy หรือแอปอื่นตอบแทน"),
            ])
        return rule("x-powered-by", "ซ่อน header X-Powered-By", [
            act(f"เพิ่มบรรทัดนี้{after_app(hints)} (header นี้บอกผู้โจมตีว่าเว็บใช้ Express)", f'{app_var(hints)}.disable("x-powered-by");'),
        ])
    if plugin_id in COOKIE_ALERTS:
        return session_cookie_rule(hints, COOKIE_ALERTS[plugin_id]) if express else rule("cookie-flags", "ตั้งค่า cookie ให้ปลอดภัย", [
            act("ตั้งค่า cookie ทุกตัวให้มี HttpOnly, Secure และ SameSite", "Set-Cookie: name=value; HttpOnly; Secure; SameSite=Lax"),
        ])
    if plugin_id == "10202":
        return csrf_rule(hints) if express else rule("csrf", "เพิ่มการป้องกัน CSRF", [
            act("เพิ่ม CSRF token ที่สุ่มต่อ session ในทุกฟอร์มที่ใช้ POST และตรวจ token ฝั่งเซิร์ฟเวอร์"),
        ])
    if plugin_id == "10028":
        return open_redirect_rule(hints, detail.get("parameter"))
    if plugin_id in ("90022", "10023", "90033"):
        return error_rule(hints) if express else None
    if plugin_id == "10031":
        return ejs_xss_rule(hints)
    if plugin_id == "10063":
        return rule("permissions-policy", "ตั้ง header Permissions-Policy", [
            act(f"เพิ่ม middleware นี้{after_app(hints)} ปิดฟีเจอร์ของเบราว์เซอร์ที่เว็บไม่ได้ใช้",
                f'{app_var(hints)}.use((req, res, next) => {{\n  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");\n  next();\n}});')
            if express else act("ตั้ง header Permissions-Policy: camera=(), microphone=(), geolocation=() ที่ web server"),
        ])
    if plugin_id == "10017":
        return rule("sri", "ตรวจความถูกต้องของ script ที่โหลดจากโดเมนอื่น", [
            act("ดาวน์โหลดไฟล์ script มาเก็บในเว็บเอง หรือเพิ่ม integrity และ crossorigin ใน tag <script> "
                "สร้างค่า integrity ด้วยคำสั่งนี้ (แทน URL ด้วย URL ของ script)",
                "curl -s URL | openssl dgst -sha384 -binary | openssl base64 -A"),
            act("แล้วใส่ใน tag", '<script src="URL" integrity="sha384-ค่าที่ได้" crossorigin="anonymous"></script>'),
        ])
    return None


# ---------- Semgrep ----------

EVAL_CALL = re.compile(r"\beval\(\s*([^()]{1,80})\s*\)")


def semgrep_rule(check_id: str | None, snippet: list | None, hints: dict | None) -> dict | None:
    check = (check_id or "").lower()
    hints = hints or {}
    code = "\n".join(line["code"].strip() for line in snippet or [])

    if "express-cookie-session" in check or "express-cookie-settings" in check:
        return session_cookie_rule(hints)
    if "csurf" in check or "csrf" in check:
        return csrf_rule(hints)
    if "open-redirect" in check:
        return open_redirect_rule(hints)
    if "eval" in check or "code-string-concat" in check:
        args = EVAL_CALL.findall(code)
        actions = []
        if args:
            replaced = "\n".join(EVAL_CALL.sub(lambda m: f"Number({m.group(1)})", line["code"].strip()) for line in snippet)
            actions.append(act("ถ้าค่าที่ส่งเข้า eval เป็นตัวเลข (เช่นค่าจากฟอร์ม) เปลี่ยนเป็น Number() แล้วตรวจว่าเป็นตัวเลขจริง", replaced))
            actions.append(act("ถ้าค่าเป็น JSON ใช้ JSON.parse() แทน eval() ห้ามส่งข้อมูลจากผู้ใช้เข้า eval, new Function หรือ setTimeout แบบ string"))
        else:
            actions.append(act("เลิกสร้างหรือรันโค้ดจาก string: ใช้ Number(), JSON.parse() หรือ object lookup แทน eval / new Function"))
        return rule("eval", "เลิกใช้ eval กับข้อมูลจากผู้ใช้", actions)
    if "detected-" in check and ("secret" in check or "hash" in check or "private-key" in check or "token" in check or "password" in check):
        return rule("secrets", "ย้ายข้อมูลลับออกจากโค้ด", [
            act("ย้ายค่านี้ออกจากไฟล์ ไปเก็บใน environment variable หรือไฟล์ .env ที่อยู่ใน .gitignore แล้วอ่านด้วย process.env", "process.env.ชื่อตัวแปร"),
            act("เปลี่ยนรหัสผ่านหรือคีย์นี้ใหม่ (rotate) เพราะค่าเดิมอยู่ในประวัติ git แล้ว ลบจากไฟล์อย่างเดียวไม่พอ"),
            act("ถ้าเป็นข้อมูลทดสอบ ไม่ใช่ของจริง ให้ใส่คอมเมนต์ท้ายบรรทัดเพื่อบันทึกว่าตรวจแล้ว", "// nosemgrep"),
        ])
    if "plaintext-http-link" in check:
        fixed = re.sub(r"\bhttp://", "https://", code) if code else None
        return rule("https-links", "เปลี่ยนลิงก์เป็น https", [act("เปลี่ยน http:// เป็น https:// ในบรรทัดนี้", fixed)])
    if "mutable-action-tag" in check:
        match = re.search(r"uses:\s*([\w.-]+/[\w.-]+)@([\w.-]+)", code)
        if match:
            repo, tag = match.groups()
            return rule("pin-actions", "ล็อก GitHub Action ด้วย commit SHA", [
                act(f"หา commit SHA ของ {repo}@{tag} ด้วยคำสั่งนี้", f"git ls-remote https://github.com/{repo} refs/tags/{tag}"),
                act("แล้วแก้บรรทัดนี้ให้ใช้ SHA แทนชื่อ tag (คอมเมนต์ไว้ว่าเป็นรุ่นไหน)", f"uses: {repo}@<SHA ที่ได้>  # {tag}"),
            ])
        return rule("pin-actions", "ล็อก GitHub Action ด้วย commit SHA", [act("แก้ uses: ให้ใช้ commit SHA เต็ม 40 ตัวแทนชื่อ tag")])
    if "no-new-privileges" in check:
        return rule("compose-hardening", "เพิ่มการป้องกันใน docker-compose", [
            act("เพิ่มใต้ service ที่ระบุในบรรทัดนี้", "security_opt:\n  - no-new-privileges:true"),
        ])
    if "writable-filesystem" in check:
        return rule("compose-hardening", "เพิ่มการป้องกันใน docker-compose", [
            act("เพิ่มใต้ service ที่ระบุ ถ้าแอปต้องเขียนไฟล์ ให้ใช้ volume หรือ tmpfs เฉพาะโฟลเดอร์นั้น", "read_only: true"),
        ])
    if "nosql" in check or "mongo" in check:
        return rule("nosql-injection", "แปลงค่าจากผู้ใช้เป็น string ก่อนใส่ใน query", [
            act("ค่าจาก req.body อาจเป็น object อย่าง {\"$ne\": null} ซึ่งข้ามการตรวจรหัสผ่านได้ แปลงเป็น String() หรือใช้ $eq ก่อนใส่ใน query",
                "{ userName: { $eq: String(req.body.userName) } }"),
        ])
    if "non-literal-regexp" in check:
        return rule("regex-escape", "escape ข้อความก่อนสร้าง RegExp", [
            act("ข้อความจากผู้ใช้ที่นำมาสร้าง RegExp อาจทำให้เซิร์ฟเวอร์ค้าง (ReDoS) escape ก่อนเสมอ",
                'const escaped = input.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&");\nconst re = new RegExp(escaped);'),
        ])
    if "xss" in check or "direct-response-write" in check:
        return rule("xss-output", "escape ข้อมูลก่อนแสดงในหน้าเว็บ", [
            act("อย่าส่งค่าจากผู้ใช้ด้วย res.send หรือ res.write ตรง ๆ ให้แสดงผ่าน template ที่ escape ให้ (EJS ใช้ <%= %>)"),
        ])
    if "using-http-server" in check:
        return rule("https", "ใช้ HTTPS", [
            act("ให้ reverse proxy (เช่น nginx) ทำ HTTPS อยู่หน้าแอป หรือใช้ https.createServer พร้อม certificate"),
        ])
    return None
