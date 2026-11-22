# ตรวจการอ่านประกาศช่องโหว่ ใช้รูปแบบข้อความจริงของ GitHub Advisory (OSV) และ Red Hat โดยไม่ต่อ internet
from advisories import advisory_for, extract_workaround, lookup_all, parse_osv, parse_redhat
from references import pick_references

# โครงสร้างเดียวกับ GHSA-9wv6-86v2-598j (path-to-regexp)
PATH_TO_REGEXP = """### Impact

A bad regular expression is generated any time you have two parameters within a single segment.

### Patches

For users of 0.1, upgrade to `0.1.10`.

### Workarounds

All versions can be patched by providing a custom regular expression for parameters after the first in a single segment.
As long as the custom regular expression does not match the text before the parameter, you will be safe.
For example, change `/:a-:b` to `/:a-:b([^-/]+)`.

If paths cannot be rewritten and versions cannot be upgraded, another alternative is to limit the URL length.

### References

* [Detailed blog post](https://blakeembrey.com/posts/2024-09-web-redos/)
"""


def test_extracts_only_the_workarounds_section():
    text, none_stated = extract_workaround(PATH_TO_REGEXP)
    assert text.startswith("All versions can be patched")
    assert "limit the URL length" in text
    assert "Detailed blog post" not in text and "Patches" not in text
    assert none_stated is False


def test_workaround_section_saying_none():
    assert extract_workaround("### Impact\nx\n### Workarounds\nThere are no known workarounds.\n### References\n- a") == (None, True)
    assert extract_workaround("## Workarounds\n\nNone\n") == (None, True)
    assert extract_workaround("### Impact\nno section here") == (None, False)
    assert extract_workaround(None) == (None, False)


def test_bold_heading_and_markdown_links():
    text, _ = extract_workaround("**Workarounds**\nUse the [safe option](https://example.org/x) instead.\n**References**\n- y")
    assert text == "Use the safe option (https://example.org/x) instead."


def test_parse_osv_and_redhat():
    assert parse_osv({"details": PATH_TO_REGEXP, "summary": "ReDoS"})["workaround"].startswith("All versions")
    boilerplate = {"mitigation": {"value": "Mitigation for this issue is either not available or the currently available options "
                                           "do not meet the Red Hat Product Security criteria comprising ease of use."},
                   "statement": "In many cases it is not possible for an attacker to trigger the vulnerable function."}
    parsed = parse_redhat(boilerplate)
    assert parsed["mitigation"] is None
    assert parsed["statement"].startswith("In many cases")
    assert parse_redhat({"mitigation": "Disable the inflateGetHeader option."})["mitigation"] == "Disable the inflateGetHeader option."


def test_lookup_uses_cache_and_skips_invalid_ids():
    calls = []

    def fake_fetch(url):
        calls.append(url)
        if "GHSA-9wv6-86v2-598j" in url:
            return {"details": PATH_TO_REGEXP}
        if "CVE-2022-37434" in url:
            return {"statement": "Not reachable in many cases."}
        return None   # เครือข่ายล่ม

    cache = {"osv:GHSA-x5pg-88wf-qq4p": {"workaround": None, "none_stated": False, "at": 1e12}}
    stats = lookup_all({"GHSA-9wv6-86v2-598j", "GHSA-x5pg-88wf-qq4p", "../../etc"}, {"CVE-2022-37434", "CVE-2099-9999", "x"}, cache, fake_fetch)
    assert stats == {"fetched": 2, "failed": 1, "cached": 1}
    assert len(calls) == 3 and all(c.startswith("https://") for c in calls)
    assert "redhat:CVE-2099-9999" not in cache   # ดึงไม่สำเร็จ ไม่เก็บ cache จะลองใหม่รอบหน้า


def test_advisory_for_collects_sources_with_urls():
    cache = {
        "osv:GHSA-9wv6-86v2-598j": {"workaround": "Use a custom regex.", "none_stated": False},
        "osv:GHSA-aaaa-bbbb-cccc": {"workaround": None, "none_stated": True},
        "redhat:CVE-2024-45296": {"mitigation": None, "statement": "Low impact."},
    }
    result = advisory_for({"vendor_ids": ["GHSA-9wv6-86v2-598j", "GHSA-aaaa-bbbb-cccc"]}, "CVE-2024-45296", cache)
    assert result["workarounds"] == [{"source": "GitHub Advisory GHSA-9wv6-86v2-598j",
                                      "url": "https://github.com/advisories/GHSA-9wv6-86v2-598j", "text": "Use a custom regex."}]
    assert [n["text"] for n in result["notes"]] == ["ประกาศระบุว่าไม่มีวิธีแก้อื่นนอกจากอัปเดต", "Low impact."]
    assert len(result["checked"]) == 3


def test_pick_references_ranks_and_filters():
    refs = pick_references([
        "https://www.cve.org/CVERecord?id=CVE-1",
        "https://github.com/x/y/commit/abc",
        "https://nvd.nist.gov/vuln/detail/CVE-1",
        "javascript:alert(1)",
        "https://github.com/advisories/GHSA-9wv6-86v2-598j",
        "https://github.com/advisories/GHSA-9wv6-86v2-598j",
        "http://insecure.example/x",
    ])
    assert [r["label"] for r in refs] == ["GitHub Advisory", "NVD", "การแก้ไขในซอร์สโค้ด"]


def test_card_shows_each_advisory_once_even_when_found_by_two_tools():
    from types import SimpleNamespace
    from report_cards import build_card
    advisory = {"workarounds": [{"source": "GitHub Advisory GHSA-9wv6-86v2-598j", "url": "https://github.com/advisories/GHSA-9wv6-86v2-598j",
                                 "text": "Use a custom regex."}], "notes": [], "checked": []}

    def member(location_type, n):
        key = "package_name" if location_type == "dependency" else "os_package"
        detail = {key: "path-to-regexp", "installed_version": "0.1.7", "vendor_ids": ["GHSA-9wv6-86v2-598j"], "advisory": advisory}
        return SimpleNamespace(id=n, location_type=location_type, location={location_type: detail}, risk_score=7.5,
                               tool_rule_id="CVE-2024-45296", cwe_id="CWE-1333", description="ReDoS", tool="trivy-dep", remediation=None)

    card = build_card([member("dependency", 1), member("container_image", 2)], {"upgrades": []})
    assert [w["source"] for w in card["workarounds"]] == ["จากประกาศ GitHub Advisory GHSA-9wv6-86v2-598j"]
    assert card["references"][0]["url"] == "https://github.com/advisories/GHSA-9wv6-86v2-598j"
    assert "NVD CVE-2024-45296" in [r["label"] for r in card["references"]]
