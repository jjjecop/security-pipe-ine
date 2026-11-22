# ตรวจการจัดข้อมูลสำหรับหน้า Dashboard ใช้ object จำลอง จึงรันได้โดยไม่ต้องเปิดฐานข้อมูล
from types import SimpleNamespace

from dashboard_data import (
    UNMAPPED_OWASP,
    build_trend,
    count_by_owasp,
    csv_safe,
    describe_location,
    group_findings,
    is_fixable,
    risk_level,
)


def make_finding(id, rule_id="rule-1", title="XSS", severity="high", risk=7.0, tool="zap", location=None, **extra):
    values = dict(
        id=id,
        tool_rule_id=rule_id,
        title=title,
        severity_normalized=severity,
        risk_score=risk,
        epss_score=None,
        cwe_id=None,
        owasp_category=None,
        tool=tool,
        location=location or {"type": "http_endpoint", "http_endpoint": {"method": "GET", "url": f"http://x/{id}"}},
    )
    values.update(extra)
    return SimpleNamespace(**values)


def dependency(fixed):
    return {
        "type": "dependency",
        "dependency": {"package_name": "lodash", "installed_version": "4.17.0", "fixed_version": fixed},
    }


def test_risk_level_is_the_worst_open_severity():
    assert risk_level({"critical": 0, "high": 2, "medium": 9, "low": 1, "info": 5}) == "high"
    assert risk_level({"critical": 1, "high": 0}) == "critical"


def test_info_only_is_not_a_risk():
    # info เป็นแค่ข้อสังเกต มีกี่รายการก็ไม่ทำให้โปรเจกต์ถูกจัดว่ามีความเสี่ยง
    assert risk_level({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 34}) == "none"
    assert risk_level({}) == "none"


def test_same_rule_on_many_urls_becomes_one_group():
    groups = group_findings([make_finding(1), make_finding(2), make_finding(3)])
    assert len(groups) == 1
    assert groups[0]["count"] == 3


def test_group_uses_highest_risk_member_and_worst_severity():
    groups = group_findings([
        make_finding(1, severity="medium", risk=5.0),
        make_finding(2, severity="critical", risk=9.5, epss_score=0.2),
        make_finding(3, severity="high", risk=7.0, epss_score=0.9),
    ])
    assert groups[0]["id"] == 2
    assert groups[0]["risk_score"] == 9.5
    assert groups[0]["severity"] == "critical"
    assert groups[0]["epss_score"] == 0.9


def test_groups_are_sorted_by_risk_descending():
    groups = group_findings([
        make_finding(1, rule_id="info-rule", severity="info", risk=1.0),
        make_finding(2, rule_id="crit-rule", severity="critical", risk=9.8),
        make_finding(3, rule_id="no-score", severity="low", risk=None),
    ])
    assert [g["key"] for g in groups] == ["crit-rule", "info-rule", "no-score"]


def test_same_cve_from_two_tools_is_one_group_listing_both():
    groups = group_findings([
        make_finding(1, rule_id="CVE-2024-1", tool="trivy-dep"),
        make_finding(2, rule_id="CVE-2024-1", tool="trivy-container"),
    ])
    assert groups[0]["tools"] == ["trivy-container", "trivy-dep"]


def test_finding_without_rule_id_groups_by_title():
    groups = group_findings([
        make_finding(1, rule_id=None, title="A"),
        make_finding(2, rule_id=None, title="A"),
        make_finding(3, rule_id=None, title="B"),
    ])
    assert sorted(g["count"] for g in groups) == [1, 2]


def test_fixable_only_when_a_fixed_version_exists():
    assert is_fixable(make_finding(1, location=dependency("4.17.21")))
    assert not is_fixable(make_finding(2, location=dependency(None)))
    assert not is_fixable(make_finding(3, location=dependency("")))
    assert not is_fixable(make_finding(4))
    groups = group_findings([make_finding(1, location=dependency("4.17.21")), make_finding(2, location=dependency(None))])
    assert groups[0]["fixable_count"] == 1


def test_owasp_counts_skip_info_and_label_unmapped():
    counts = count_by_owasp([
        make_finding(1, owasp_category="A03:2021 - Injection"),
        make_finding(2, owasp_category="A03:2021 - Injection"),
        make_finding(3, owasp_category=None),
        make_finding(4, owasp_category="A05:2021 - Security Misconfiguration", severity="info"),
    ])
    assert counts == {"A03:2021 - Injection": 2, UNMAPPED_OWASP: 1}


def test_trend_keeps_latest_report_per_job_and_skips_bad_summaries():
    points = build_trend([
        (1, "t1", {"severity": {"high": 3, "low": 1}, "total_open": 4}),
        (2, "t2", None),
        (3, "t3", {"severity": {"high": 9}}),
        (3, "t3", {"severity": {"high": 2, "critical": 1}}),
    ])
    assert [p["scan_job_id"] for p in points] == [1, 3]
    assert points[0]["total_open"] == 4
    assert points[1]["total_open"] == 3
    assert points[1]["by_severity"]["critical"] == 1
    assert points[1]["by_severity"]["medium"] == 0


def test_csv_safe_neutralises_spreadsheet_formulas():
    assert csv_safe("=HYPERLINK(\"http://evil\")") == "'=HYPERLINK(\"http://evil\")"
    assert csv_safe("+1") == "'+1"
    assert csv_safe("-1") == "'-1"
    assert csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert csv_safe("normal title") == "normal title"
    assert csv_safe(None) == ""
    assert csv_safe(7.5) == "7.5"


def test_describe_location_for_each_type():
    assert describe_location(make_finding(1)) == "GET http://x/1"
    assert describe_location(make_finding(1, location=dependency(None))) == "lodash 4.17.0"
    code = {"type": "code", "code": {"file_path": "app/a.js", "line_start": 12}}
    assert describe_location(make_finding(1, location=code)) == "app/a.js:12"
