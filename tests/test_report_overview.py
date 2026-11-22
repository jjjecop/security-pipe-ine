# ตรวจส่วนสรุปของรายงาน PDF ใช้ object จำลอง จึงรันได้โดยไม่ต้องเปิดฐานข้อมูล
from types import SimpleNamespace

from generate_report import TOP_PRIORITY_COUNT, build_overview, env

MALICIOUS = '<script>alert("xss")</script>'


def raw(severity, tool="zap", fixed=None):
    location = {"type": "dependency", "dependency": {"package_name": "lodash", "installed_version": "1.0", "fixed_version": fixed}}
    return SimpleNamespace(severity_normalized=severity, tool=tool, location=location)


def grouped(severity, title="t", **extra):
    values = {
        "title": title,
        "risk_score": 9.0,
        "epss_score": None,
        "tool": "semgrep",
        "severity": severity,
        "owasp_category": None,
        "cwe_id": None,
        "location_label": "code",
        "location_detail": "app.js",
        "remediation_workaround": None,
    }
    values.update(extra)
    return values


def test_overview_counts_and_risk_level():
    findings = [raw("critical", "trivy-dep", fixed="2.0"), raw("high"), raw("high"), raw("info")]
    overview = build_overview(findings, [grouped("critical"), grouped("high"), grouped("info")])
    assert overview["risk_level"] == "critical"
    assert overview["worst_count"] == 1
    assert overview["total"] == 4
    assert overview["actionable"] == 3
    assert overview["unique_issues"] == 3
    assert overview["fixable"] == 1
    assert [t["tool"] for t in overview["tools"]] == ["zap", "trivy-dep"]
    assert overview["tools"][0]["percent"] == 100


def test_priorities_skip_info_and_are_limited():
    groups = [grouped("info")] + [grouped("high", title=str(i)) for i in range(TOP_PRIORITY_COUNT + 5)]
    overview = build_overview([raw("high")], groups)
    assert len(overview["priorities"]) == TOP_PRIORITY_COUNT
    assert all(item["severity"] != "info" for item in overview["priorities"])


def test_overview_with_no_findings():
    overview = build_overview([], [])
    assert overview["risk_level"] == "none"
    assert overview["tools"] == []
    assert overview["priorities"] == []


def test_new_report_fields_are_escaped():
    # ทุกค่าที่มาจากผลสแกน (ชื่อ ตำแหน่ง คำแนะนำ) ต้องถูก escape ในส่วนใหม่ของรายงานด้วย
    finding = grouped(
        "high",
        title=MALICIOUS,
        severity_label="สูง",
        tool_label="ซอร์สโค้ด",
        location_count=1,
        locations=[MALICIOUS],
        description_short=MALICIOUS,
        fix={
            "info_only": False,
            "upgrades": [{
                "package": MALICIOUS, "installed": "1", "fixed": "2", "command": MALICIOUS, "major_change": False,
                "headline": MALICIOUS, "where": MALICIOUS, "actions": [{"text": MALICIOUS, "code": MALICIOUS}],
            }],
            "upgrade_count": 1,
            "no_fix_packages": [MALICIOUS],
            "no_fix_count": 1,
            "code_fixes": [{"key": "k", "title": MALICIOUS, "actions": [{"text": MALICIOUS, "code": MALICIOUS}]}],
            "snippets": [{"file": MALICIOUS, "lines": [{"line": 1, "code": MALICIOUS}]}],
            "plan": [],
            "tool_advice": MALICIOUS,
            "general_advice": MALICIOUS,
            "general_label": "แนวทาง",
            "notes": [MALICIOUS],
        },
        remediation_workaround=MALICIOUS,
        card={
            "category": "library",
            "what": {"description": MALICIOUS, "cwe": MALICIOUS, "id": MALICIOUS},
            "where": [MALICIOUS], "places": [MALICIOUS], "place_count": 1,
            "snippets": [{"file": MALICIOUS, "lines": [{"line": 1, "code": MALICIOUS}]}],
            "evidence": MALICIOUS,
            "workarounds": [{"source": MALICIOUS, "url": MALICIOUS, "title": MALICIOUS, "text": MALICIOUS, "code": MALICIOUS,
                             "steps": [{"text": MALICIOUS, "code": MALICIOUS}]}],
            "notes": [{"source": MALICIOUS, "url": MALICIOUS, "text": MALICIOUS}],
            "none_text": MALICIOUS,
            "updates": [{"headline": MALICIOUS, "warn": MALICIOUS, "actions": [{"text": MALICIOUS, "code": MALICIOUS}]}],
            "update_notes": [MALICIOUS],
            "references": [{"label": MALICIOUS, "url": MALICIOUS}],
        },
    )
    overview = build_overview([raw("high")], [finding])
    html = env.get_template("report_template.html").render(
        project_name=MALICIOUS,
        report_date="2026-11-18 10:00",
        severity_data=[{"severity": "high", "count": 1}],
        top_findings=[finding],
        overview=overview,
    )
    assert MALICIOUS not in html
    assert "&lt;script&gt;" in html
    assert "ช่องโหว่ในไลบรารีที่แอปใช้" in html and "แก้อย่างไร" in html
