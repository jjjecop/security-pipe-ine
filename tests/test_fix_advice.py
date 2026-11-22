# ตรวจการสร้างวิธีแก้ ใช้รูปแบบข้อมูลจริงของ Trivy และ ZAP (ดู thesis_evidence/defectdojo_compare)
from types import SimpleNamespace

from fix_advice import best_fixed_version, build_fix, parse_purl, short_text, upgrade_step
from dependency_paths import image_package_location, npm_dependency_info, read_dockerfile
from normalizer import normalize_trivy_container_finding, normalize_trivy_finding, normalize_zap_finding


def dep(name, installed, fixed, purl=None, location_type="dependency"):
    key = "package_name" if location_type == "dependency" else "os_package"
    detail = {key: name, "installed_version": installed, "fixed_version": fixed, "purl": purl}
    if location_type == "container_image":
        detail["image_ref"] = "nodegoat:latest"
    return {"type": location_type, location_type: detail}


def finding(location_type, location, severity="high", remediation=None, tool="trivy-dep"):
    return SimpleNamespace(
        location_type=location_type, location=location, severity_normalized=severity, remediation=remediation, tool=tool
    )


# ---------- เลือกเวอร์ชันและอ่าน PURL ----------

def test_prefers_fixed_version_in_same_major():
    # ตัวอย่างจริงจาก Trivy: ajv 6.12.6 มีเวอร์ชันแก้ไข "8.18.0, 6.14.0"
    assert best_fixed_version("6.12.6", "8.18.0, 6.14.0") == "6.14.0"
    assert best_fixed_version("0.3.5", "4.0.10") == "4.0.10"
    assert best_fixed_version("1.0", "") is None
    assert best_fixed_version("1.0", None) is None


def test_parse_purl():
    assert parse_purl("pkg:npm/body-parser@1.18.3") == ("npm", None)
    assert parse_purl("pkg:apk/alpine/libcrypto1.1@1.1.1n-r0?arch=x86_64&distro=3.15.4") == ("apk", "alpine 3.15.4")
    assert parse_purl("pkg:deb/debian/zlib1g@1.2.11?distro=debian-10") == ("deb", "debian debian-10")
    assert parse_purl(None) == (None, None)
    assert parse_purl("not a purl") == (None, None)


# ---------- คำสั่งอัปเกรด ----------

def test_npm_upgrade_command_and_major_change_warning():
    step = upgrade_step("dependency", dep("marked", "0.3.5", "4.0.10", "pkg:npm/marked@0.3.5"))
    assert step["command"] == "npm install marked@4.0.10"
    assert step["major_change"] is True
    same_major = upgrade_step("dependency", dep("ajv", "6.12.6", "8.18.0, 6.14.0", "pkg:npm/ajv@6.12.6"))
    assert same_major["command"] == "npm install ajv@6.14.0"
    assert same_major["major_change"] is False


def test_os_package_gets_dockerfile_command_without_major_warning():
    location = dep("zlib1g", "1:1.2.11.dfsg-1", "1:1.2.11.dfsg-1+deb10u2", "pkg:deb/debian/zlib1g@1?distro=debian-10", "container_image")
    step = upgrade_step("container_image", location)
    assert step["command"] == "RUN apt-get update && apt-get install -y --only-upgrade zlib1g"
    assert step["os_package"] is True
    assert step["major_change"] is False
    apk = upgrade_step("container_image", dep("libcrypto1.1", "1.1.1n-r0", "1.1.1t-r0", "pkg:apk/alpine/libcrypto1.1@1", "container_image"))
    assert apk["command"] == "RUN apk upgrade --no-cache libcrypto1.1"


def test_no_command_without_purl_or_with_unsafe_name():
    # ข้อมูลเก่าก่อนเก็บ PURL: ยังบอกเวอร์ชันได้ แต่ไม่รู้ว่าเป็น npm หรืออะไร จึงไม่เดาคำสั่ง
    old = upgrade_step("dependency", dep("lodash", "4.17.4", "4.17.21"))
    assert old["fixed"] == "4.17.21" and old["command"] is None
    evil = upgrade_step("dependency", dep("x; rm -rf /", "1.0", "2.0", "pkg:npm/x@1.0"))
    assert evil["command"] is None
    evil_version = upgrade_step("dependency", dep("lodash", "1.0", "2.0 && curl evil", "pkg:npm/lodash@1.0"))
    assert evil_version["command"] is None


# ---------- รวมเป็นวิธีแก้ของทั้งกลุ่ม ----------

def test_os_packages_hide_code_level_cwe_advice():
    # คำแนะนำแบบ "ตรวจขนาดบัฟเฟอร์" เขียนสำหรับคนที่เขียน zlib เอง ไม่ใช่คนที่แค่ใช้ zlib ใน image
    location = dep("zlib1g", "1.0", "1.1", "pkg:deb/debian/zlib1g@1.0?distro=10", "container_image")
    fix = build_fix([finding("container_image", location)], "CWE-787", "ตรวจขนาดบัฟเฟอร์ก่อนคัดลอก")
    assert fix["general_advice"] is None
    assert any("เปลี่ยน base image" in note for note in fix["notes"])
    assert any("build Docker image ใหม่" in note for note in fix["notes"])


def test_library_keeps_cwe_advice_labelled_as_general():
    location = dep("y18n", "3.2.1", "4.0.1", "pkg:npm/y18n@3.2.1")
    fix = build_fix([finding("dependency", location)], "CWE-1321", "Object.freeze(Object.prototype)")
    assert fix["general_advice"] == "Object.freeze(Object.prototype)"
    assert "CWE-1321" in fix["general_label"]
    assert "ถ้ายังอัปเกรดไม่ได้" in fix["general_label"]
    # ไม่รู้ว่าอยู่ใน package.json หรือไม่ (ไม่มี package-lock.json) จึงบอกทั้งสองกรณี
    assert "overrides" in fix["upgrades"][0]["actions"][0]["text"]


def test_same_package_from_two_tools_is_listed_once_per_place():
    a = finding("dependency", dep("lodash", "4.17.4", "4.17.21", "pkg:npm/lodash@4.17.4"))
    b = finding("dependency", dep("lodash", "4.17.4", "4.17.21", "pkg:npm/lodash@4.17.4"))
    c = finding("container_image", dep("lodash", "4.17.4", "4.17.21", "pkg:npm/lodash@4.17.4", "container_image"))
    fix = build_fix([a, b, c])
    # รุ่นเดียวกัน แก้วิธีเดียวกัน จึงเหลือขั้นตอนเดียว แต่ยังจำว่ามีใน image ด้วย
    assert fix["upgrade_count"] == 1
    assert fix["upgrades"][0]["in_image"] is True


def test_package_without_fixed_version():
    fix = build_fix([finding("dependency", dep("node-esapi", "0.0.1", None, "pkg:npm/node-esapi@0.0.1"))])
    assert fix["upgrades"] == []
    assert fix["no_fix_packages"] == ["node-esapi"]
    assert any("ยังไม่มีเวอร์ชันแก้ไข" in note for note in fix["notes"])


def test_zap_solution_and_places_to_edit():
    http = {"type": "http_endpoint", "http_endpoint": {"method": "POST", "url": "http://h/login", "parameter": "userName"}}
    fix = build_fix([finding("http_endpoint", http, remediation="Validate the redirect target.", tool="zap")], "CWE-601", "ใช้ allow-list")
    assert fix["tool_advice"] == "Validate the redirect target."
    assert fix["general_advice"] == "ใช้ allow-list"


def test_code_finding_keeps_cwe_advice():
    code = {"type": "code", "code": {"file_path": "app/routes/contributions.js", "line_start": 32}}
    fix = build_fix([finding("code", code, tool="semgrep")], "CWE-95", "อย่าใช้ eval")
    assert fix["general_advice"] == "อย่าใช้ eval"
    assert fix["upgrades"] == [] and fix["notes"] == []


def test_info_only_group():
    http = {"type": "http_endpoint", "http_endpoint": {"method": "GET", "url": "http://h/", "parameter": None}}
    assert build_fix([finding("http_endpoint", http, severity="info", tool="zap")])["info_only"] is True


def test_short_text_cuts_at_word_boundary():
    assert short_text(None) is None
    assert short_text("short") == "short"
    text = "word " * 200
    result = short_text(text, limit=50)
    assert len(result) <= 51 and result.endswith("…")


# ---------- ข้อมูลที่ normalizer ต้องเก็บไว้ ----------

def test_zap_solution_is_kept_as_plain_text():
    alert = {
        "pluginid": "10038",
        "name": "CSP Header Not Set",
        "riskcode": "2",
        "desc": "<p>CSP is missing.</p>",
        "solution": "<p>Set the Content-Security-Policy header.</p><p>Use helmet.</p>",
        "cweid": "693",
    }
    result = normalize_zap_finding(alert, {"uri": "http://h/", "method": "GET"})
    assert result["remediation"] == "Set the Content-Security-Policy header.\nUse helmet."
    assert result["description"] == "CSP is missing."
    empty = normalize_zap_finding(dict(alert, solution="<p>N/A</p>"), {"uri": "http://h/", "method": "GET"})
    assert empty["remediation"] is None


def test_trivy_keeps_purl():
    raw = {
        "PkgName": "body-parser",
        "VulnerabilityID": "CVE-2024-45590",
        "InstalledVersion": "1.18.3",
        "FixedVersion": "1.20.3",
        "PkgIdentifier": {"PURL": "pkg:npm/body-parser@1.18.3"},
    }
    assert normalize_trivy_finding(raw)["location"]["dependency"]["purl"] == "pkg:npm/body-parser@1.18.3"
    image = normalize_trivy_container_finding(dict(raw, PkgIdentifier={"PURL": "pkg:apk/alpine/x@1"}), "img")
    assert image["location"]["container_image"]["purl"] == "pkg:apk/alpine/x@1"
    no_identifier = dict(raw)
    del no_identifier["PkgIdentifier"]
    assert normalize_trivy_finding(no_identifier)["location"]["dependency"]["purl"] is None


# ---------- บอกว่าต้องแก้ตรงไหน ----------

BOARD_DOCKERFILE = {
    "file": "Dockerfile", "from_line": 1, "from_image": "node:22-alpine", "cmd_line": 8, "cmd": '["node", "server.js"]',
    "npm_run_line": 5, "user_line": None, "runs_with_npm": False,
}


def image_pkg(name, installed, fixed, pkg_path, dockerfile=BOARD_DOCKERFILE, npm=None):
    detail = {
        "os_package": name, "installed_version": installed, "fixed_version": fixed,
        "purl": f"pkg:npm/{name}@{installed}", "pkg_path": pkg_path, "image_ref": "board-year4:test",
        "dockerfile": dockerfile,
    }
    if npm:
        detail["npm"] = npm
    return {"type": "container_image", "container_image": detail}


def test_package_inside_base_image_npm_is_not_an_app_upgrade():
    # กรณีจริง: ip-address อยู่ใน npm ที่มากับ node:22-alpine ไม่ใช่ไลบรารีของแอป
    location = image_pkg("ip-address", "10.1.0", "10.3.1", "usr/local/lib/node_modules/npm/node_modules/ip-address/package.json")
    fix = build_fix([finding("container_image", location)], "CWE-20", "ตรวจสอบ input")
    step = fix["upgrades"][0]
    assert step["kind"] == "global_tool"
    assert "npm install ip-address" not in str(step["actions"])
    assert "/usr/local/lib/node_modules/npm/node_modules/ip-address" in step["where"]
    # แอปเริ่มด้วย node server.js จึงแนะนำให้ลบ npm ก่อน และบอกบรรทัดที่ต้องใส่
    assert step["actions"][0]["code"] == "RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx"
    assert "ต่อจากบรรทัด 5" in step["actions"][0]["text"]
    assert step["actions"][1]["code"] == "RUN npm install -g npm@latest"
    # ผู้ใช้แก้โค้ดของ npm ไม่ได้ คำแนะนำ "ตรวจสอบ input" จึงไม่เกี่ยว
    assert fix["general_advice"] is None


def test_npm_removal_must_come_before_user_line():
    dockerfile = dict(BOARD_DOCKERFILE, npm_run_line=5, user_line=12)
    location = image_pkg("ip-address", "10.1.0", "10.3.1", "usr/local/lib/node_modules/npm/node_modules/ip-address/package.json", dockerfile)
    text = build_fix([finding("container_image", location)])["upgrades"][0]["actions"][0]["text"]
    assert "ก่อนบรรทัด 12" in text


def test_npm_not_removed_when_app_starts_with_npm():
    dockerfile = dict(BOARD_DOCKERFILE, cmd='["npm", "start"]', runs_with_npm=True)
    location = image_pkg("ip-address", "10.1.0", "10.3.1", "usr/local/lib/node_modules/npm/node_modules/ip-address/package.json", dockerfile)
    step = build_fix([finding("container_image", location)])["upgrades"][0]
    assert [a["code"] for a in step["actions"]] == ["RUN npm install -g npm@latest"]
    assert "ลบ npm ออกไม่ได้" in step["where"]


def test_npm_bundled_package_without_fix_still_has_a_way_out():
    location = image_pkg("tar", "6.1.0", None, "usr/local/lib/node_modules/npm/node_modules/tar/package.json")
    fix = build_fix([finding("container_image", location)])
    assert fix["upgrades"][0]["kind"] == "global_tool"
    assert fix["no_fix_packages"] == []


def test_indirect_dependency_says_which_package_pulls_it_in():
    location = dep("qs", "6.2.0", "6.2.4", "pkg:npm/qs@6.2.0")
    location["dependency"]["npm"] = {"direct": False, "section": "dependencies", "chain": ["body-parser", "qs"], "dev": False}
    step = build_fix([finding("dependency", location)])["upgrades"][0]
    assert "body-parser → qs" in step["where"]
    assert step["actions"][0]["code"] == '"overrides": {\n  "qs": "6.2.4"\n}'
    assert step["actions"][1]["code"] == "npm install body-parser@latest"


def test_direct_dependency_and_dev_dependency():
    location = dep("marked", "0.3.5", "4.0.10", "pkg:npm/marked@0.3.5")
    location["dependency"]["npm"] = {"direct": True, "section": "dependencies", "chain": ["marked"], "dev": False}
    step = build_fix([finding("dependency", location)])["upgrades"][0]
    assert step["actions"][0]["code"] == "npm install marked@4.0.10"
    assert step["major_change"] is True
    location["dependency"]["npm"] = {"direct": True, "section": "devDependencies", "chain": ["marked"], "dev": True}
    step = build_fix([finding("dependency", location)])["upgrades"][0]
    assert step["actions"][0]["code"] == "npm install marked@4.0.10 --save-dev"
    assert "--omit=dev" in step["where"]


def test_os_package_says_where_to_put_the_line():
    location = dep("zlib", "1.2.12-r0", "1.2.12-r2", "pkg:apk/alpine/zlib@1.2.12-r0?distro=3.15.4", "container_image")
    location["container_image"]["dockerfile"] = BOARD_DOCKERFILE
    fix = build_fix([finding("container_image", location)])
    step = fix["upgrades"][0]
    assert step["actions"][0]["code"] == "RUN apk upgrade --no-cache zlib"
    assert "ต่อจากบรรทัด 1 (FROM node:22-alpine)" in step["actions"][0]["text"]
    assert any("node:22-alpine ที่ Dockerfile บรรทัด 1" in note for note in fix["notes"])


# ---------- อ่าน package-lock.json, PkgPath และ Dockerfile ----------

LOCK = {
    "": {"dependencies": {"express": "^4", "marked": "^0.3"}, "devDependencies": {"grunt": "^1"}},
    "node_modules/express": {"version": "4.17.0", "dependencies": {"body-parser": "1.19.0"}},
    "node_modules/body-parser": {"version": "1.19.0", "dependencies": {"qs": "6.7.0"}},
    "node_modules/qs": {"version": "6.7.0"},
    "node_modules/marked": {"version": "0.3.5"},
    "node_modules/grunt": {"version": "1.0.0", "dev": True, "dependencies": {"minimatch": "3"}},
    "node_modules/grunt/node_modules/minimatch": {"version": "3.0.0", "dev": True},
}


def test_npm_chain_from_lockfile():
    assert npm_dependency_info(LOCK, "marked", "0.3.5")["direct"] is True
    qs = npm_dependency_info(LOCK, "qs", "6.7.0")
    assert qs["chain"] == ["express", "body-parser", "qs"] and qs["direct"] is False
    minimatch = npm_dependency_info(LOCK, "minimatch", "3.0.0")
    assert minimatch["chain"] == ["grunt", "minimatch"] and minimatch["section"] == "devDependencies"
    assert npm_dependency_info(LOCK, "qs", "9.9.9") is None
    assert npm_dependency_info(None, "qs", None) is None


def test_image_package_location():
    npm = image_package_location("usr/local/lib/node_modules/npm/node_modules/har-validator/node_modules/ajv/package.json")
    assert npm == {"root": "/usr/local/lib", "chain": ["npm", "har-validator", "ajv"], "global_tool": "npm"}
    app = image_package_location("home/node/app/node_modules/qs/package.json")
    assert app["global_tool"] is None and app["root"] == "/home/node/app"
    assert image_package_location("usr/lib/libz.so") is None
    assert image_package_location(None) is None


def test_read_dockerfile_uses_final_stage(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM node:12-alpine\nRUN npm install\nCMD [\"npm\", \"start\"]\n\n"
        "# final\nFROM node:22-alpine\nWORKDIR /app\nRUN npm ci --omit=dev \\\n    && rm -f x\nUSER node\nCMD [\"node\", \"server.js\"]\n",
        encoding="utf-8",
    )
    info = read_dockerfile(str(tmp_path))
    assert info["from_line"] == 6 and info["from_image"] == "node:22-alpine"
    assert info["npm_run_line"] == 8 and info["user_line"] == 10 and info["cmd_line"] == 11
    assert info["runs_with_npm"] is False
    assert read_dockerfile(str(tmp_path / "missing")) is None


# ---------- กฎวิธีแก้ที่ไม่ต้องอัปเกรด และแผนการแก้ ----------

from code_context import RepoContext, strip_js_comments
from fix_advice import merge_plans, override_lines
from fix_rules import semgrep_rule, zap_rule


def zap(plugin_id, hints, param=None, severity="medium"):
    location = {"type": "http_endpoint", "http_endpoint": {"method": "GET", "url": "http://h/", "parameter": param, "app_hints": hints}}
    return SimpleNamespace(location_type="http_endpoint", location=location, severity_normalized=severity, remediation="ZAP advice",
                           tool="zap", tool_rule_id=plugin_id)


EXPRESS = {"framework": "express", "app_var": "app",
           "express_app": {"file": "server.js", "line": 6, "code": "const app = express()"},
           "session": {"file": "server.js", "line": 11, "code": "app.use(session({"}}


def test_missing_header_without_helmet_says_where_to_add_it():
    fix = build_fix([zap("10021", EXPRESS)])
    rule = fix["code_fixes"][0]
    assert rule["key"] == "helmet"
    assert "server.js บรรทัด 6" in rule["actions"][1]["text"]
    assert rule["actions"][1]["code"] == 'const helmet = require("helmet");\napp.use(helmet());'
    # มีวิธีแก้เฉพาะแล้ว ไม่ต้องแสดงคำแนะนำทั่วไปซ้ำ
    assert fix["tool_advice"] is None and fix["general_advice"] is None


def test_missing_header_with_helmet_points_to_existing_line():
    hints = dict(EXPRESS, helmet={"file": "server.js", "line": 22, "code": "app.use(helmet({"})
    rule = zap_rule("10020", {}, hints)
    assert rule["key"].startswith("helmet-check")
    assert "server.js บรรทัด 22" in rule["actions"][0]["text"] and "frameguard" in rule["actions"][0]["text"]


def test_header_rule_without_express_gives_server_config():
    rule = zap_rule("10021", {}, None)
    assert rule["actions"][0]["code"] == 'add_header X-Content-Type-Options "nosniff" always;'


def test_cookie_and_csrf_rules_use_app_locations():
    cookie = zap_rule("10054", {}, EXPRESS)
    assert "server.js บรรทัด 11" in cookie["actions"][0]["text"] and 'sameSite: "lax"' in cookie["actions"][0]["code"]
    with_csrf = dict(EXPRESS, csrf={"file": "server.js", "line": 49, "code": "x"}, csrf_field="_csrf", csrf_local="csrfToken")
    form = zap_rule("10202", {}, with_csrf)
    assert form["actions"][0]["code"] == '<input type="hidden" name="_csrf" value="<%= csrfToken %>">'


def test_open_redirect_lists_real_lines_and_rejects_protocol_relative():
    hints = dict(EXPRESS, redirects=[{"file": "server.js", "line": 62, "code": "res.redirect(req.query.next || '/')"}])
    rule = zap_rule("10028", {"parameter": "next"}, hints)
    assert "server.js บรรทัด 62" in rule["actions"][0]["text"]
    assert '!target.startsWith("//")' in rule["actions"][0]["code"]
    bad = zap_rule("10028", {"parameter": "x); evil("}, hints)
    assert "req.query.next" in bad["actions"][0]["code"]


def test_informational_zap_alert_has_no_fix():
    assert build_fix([zap("10027", EXPRESS, severity="info")])["code_fixes"] == []


def test_eval_rule_rewrites_the_real_line():
    snippet = [{"line": 32, "code": "        const preTax = eval(req.body.preTax);"}]
    rule = semgrep_rule("javascript.browser.security.eval-detected.eval-detected", snippet, None)
    assert rule["actions"][0]["code"] == "const preTax = Number(req.body.preTax);"


def test_semgrep_rules_for_links_and_actions():
    link = semgrep_rule("html.security.plaintext-http-link.plaintext-http-link", [{"line": 3, "code": '<a href="http://x.org">'}], None)
    assert link["actions"][0]["code"] == '<a href="https://x.org">'
    pin = semgrep_rule("yaml.github-actions.security.github-actions-mutable-action-tag", [{"line": 9, "code": "- uses: actions/checkout@v2"}], None)
    assert pin["actions"][0]["code"] == "git ls-remote https://github.com/actions/checkout refs/tags/v2"
    assert semgrep_rule("some.unknown.rule", None, None) is None


def test_unused_direct_dependency_can_be_uninstalled():
    location = dep("lodash", "4.17.4", "4.17.21", "pkg:npm/lodash@4.17.4")
    location["dependency"].update(npm={"direct": True, "section": "dependencies", "chain": ["lodash"], "dev": False}, usage=[], usage_of="lodash")
    step = build_fix([finding("dependency", location)])["upgrades"][0]
    assert step["actions"][-1]["code"] == "npm uninstall lodash"
    assert "ที่เรียกใช้ lodash" in step["where"] and "ไม่พบ" in step["where"]
    location["dependency"]["usage"] = [{"file": "server.js", "line": 3, "code": "const _ = require('lodash')"}]
    step = build_fix([finding("dependency", location)])["upgrades"][0]
    assert "server.js บรรทัด 3" in step["where"]
    assert all(a["code"] != "npm uninstall lodash" for a in step["actions"])


def test_plan_merges_same_action_and_sorts_by_severity_then_count():
    via = lambda name, inst, fixed: dict(dep(name, inst, fixed, f"pkg:npm/{name}@{inst}"))
    a = via("qs", "6.7.0", "6.7.3"); a["dependency"]["npm"] = {"direct": False, "section": "dependencies", "chain": ["express", "qs"]}
    b = via("cookie", "0.4.0", "0.7.0"); b["dependency"]["npm"] = {"direct": False, "section": "dependencies", "chain": ["express", "cookie"]}
    fix_high = build_fix([finding("dependency", a), finding("dependency", b)])
    fix_medium = build_fix([zap("10021", EXPRESS), zap("10021", EXPRESS), zap("10021", EXPRESS)])
    plan, total = merge_plans([fix_medium, fix_high])
    assert [p["key"] for p in plan] == ["npm-via:express", "helmet"]
    assert plan[0]["count"] == 2 and plan[1]["count"] == 3
    assert plan[0]["code"] == '"overrides": {\n  "cookie": "0.7.0",\n  "qs": "6.7.3"\n}'


def test_override_targets_installed_version_when_majors_differ():
    assert override_lines({"minimatch@3.0.4": "3.1.2", "minimatch@9.0.0": "9.0.5"}) == [
        '  "minimatch@3.0.4": "3.1.2"', '  "minimatch@9.0.0": "9.0.5"']
    assert override_lines({"qs@6.7.0": "6.7.3", "qs@6.5.0": "6.5.3"}) == ['  "qs": "6.7.3"']


def test_strip_comments_keeps_line_numbers():
    text = 'a = 1 // app.use(helmet())\n/* app.use(\n helmet()) */\nb = "// not a comment"\n'
    stripped = strip_js_comments(text)
    assert stripped.count("\n") == text.count("\n")
    assert "helmet" not in stripped and '"// not a comment"' in stripped


def test_repo_context_reads_app_structure(tmp_path):
    (tmp_path / "server.js").write_text(
        "const express = require('express')\nconst session = require('express-session')\n// const helmet = require('helmet')\n"
        "const app = express()\napp.use(session({ secret: 'x' }))\n"
        "app.get('/go', (req, res) => res.redirect(req.query.next || '/'))\n"
        "app.get('/p', (req, res) => res.redirect('/posts/' + req.params.id))\n", encoding="utf-8")
    (tmp_path / "views").mkdir()
    (tmp_path / "views" / "index.ejs").write_text("<p><%- q %></p>\n<%- include('x') %>\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("require('ignored')", encoding="utf-8")
    ctx = RepoContext(str(tmp_path))
    hints = ctx.hints()
    assert hints["express_app"]["line"] == 4 and hints["session"]["line"] == 5
    assert "helmet" not in hints
    assert [r["line"] for r in hints["redirects"]] == [6]
    assert [r["line"] for r in hints["ejs_unescaped"]] == [1]
    assert ctx.usage("express")[0]["line"] == 1 and ctx.usage("lodash") == [] and ctx.usage("ignored") == []
    assert ctx.snippet("server.js", 4) == [{"line": 4, "code": "const app = express()"}]
    assert ctx.snippet("../outside.js", 1) is None
    assert RepoContext(None).usage("express") is None


def test_same_package_in_several_versions_becomes_one_step_without_conflicts():
    def via(installed, fixed, chain):
        location = dep("minimist", installed, fixed, f"pkg:npm/minimist@{installed}")
        location["dependency"].update(npm={"direct": False, "section": "dependencies", "chain": chain}, usage=[], usage_of=chain[0])
        return finding("dependency", location)
    fix = build_fix([
        via("1.2.5", "1.2.6", ["forever", "prettyjson", "minimist"]),
        via("1.2.0", "1.2.6", ["forever", "rc", "minimist"]),
        via("0.0.8", "0.2.4", ["forever", "mkdirp", "minimist"]),
    ])
    assert fix["upgrade_count"] == 1
    step = fix["upgrades"][0]
    assert "0.0.8, 1.2.0, 1.2.5" in step["headline"]
    overrides = step["actions"][0]["code"]
    # หลายเวอร์ชันหลัก: ระบุรุ่นที่ติดตั้งในชื่อ ไม่บังคับทุกตัวเป็นรุ่นเดียว
    assert '"minimist@0.0.8": "0.2.4"' in overrides and '"minimist@1.2.5": "1.2.6"' in overrides
    assert step["actions"][-1]["code"] == "npm uninstall forever"


def test_plan_offers_uninstall_when_parent_is_unused():
    def via(name, unused):
        location = dep(name, "1.0.0", "1.0.1", f"pkg:npm/{name}@1.0.0")
        location["dependency"].update(npm={"direct": False, "section": "dependencies", "chain": ["forever", name]},
                                      usage=[] if unused else [{"file": "Procfile", "line": 1, "code": "forever"}], usage_of="forever")
        return finding("dependency", location)
    plan, _ = merge_plans([build_fix([via("a", True)]), build_fix([via("b", True)])])
    assert plan[0]["alt_code"] == "npm uninstall forever" and "2 ตำแหน่ง" in plan[0]["alt_text"]
    # ถ้ามีที่ไหนใช้ forever อยู่ (เช่นใน Procfile) ห้ามแนะนำให้ถอด
    plan, _ = merge_plans([build_fix([via("a", True)]), build_fix([via("b", False)])])
    assert "alt_code" not in plan[0]


def test_command_usage_in_scripts_and_procfile(tmp_path):
    (tmp_path / "package.json").write_text(
        '{\n  "name": "x",\n  "scripts": {\n    "dev": "nodemon server.js"\n  },\n  "dependencies": {\n    "forever": "1",\n    "nodemon": "1"\n  }\n}\n',
        encoding="utf-8")
    (tmp_path / "Procfile").write_text("web: ./node_modules/.bin/forever -m 5 server.js\n", encoding="utf-8")
    (tmp_path / "server.js").write_text("console.log(1)\n", encoding="utf-8")
    ctx = RepoContext(str(tmp_path))
    assert ctx.usage("forever") == [{"file": "Procfile", "line": 1, "code": "web: ./node_modules/.bin/forever -m 5 server.js"}]
    assert ctx.usage("nodemon")[0]["line"] == 4
    # อยู่ใน dependencies อย่างเดียว ไม่นับว่าใช้
    assert ctx.usage("dont-sniff-mimetype") == []


def test_never_suggest_removing_an_unused_security_library():
    # NodeGoat ติดตั้ง helmet ไว้แต่คอมเมนต์การใช้งานออก ต้องแนะนำให้เปิดใช้ ไม่ใช่ถอดออก
    location = dep("helmet", "2.3.0", "3.21.1", "pkg:npm/helmet@2.3.0")
    location["dependency"].update(npm={"direct": True, "section": "dependencies", "chain": ["helmet"]}, usage=[], usage_of="helmet")
    step = build_fix([finding("dependency", location)])["upgrades"][0]
    assert all("uninstall" not in (a["code"] or "") for a in step["actions"])
    via = dep("connect", "3.0.0", "3.0.1", "pkg:npm/connect@3.0.0")
    via["dependency"].update(npm={"direct": False, "section": "dependencies", "chain": ["helmet", "connect"]}, usage=[], usage_of="helmet")
    plan, _ = merge_plans([build_fix([finding("dependency", via)])])
    assert "alt_code" not in plan[0]
