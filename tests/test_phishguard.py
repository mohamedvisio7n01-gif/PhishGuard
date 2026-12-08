import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer import InvalidURL, analyze  # noqa: E402
from app import app  # noqa: E402


# ---- Test plan from the documentation (Section 14) + examples (Section 8) ----
@pytest.mark.parametrize(
    "url, allowed",
    [
        ("https://www.google.com", {"low"}),
        ("http://192.0.2.10/login", {"high"}),
        ("http://a.b.c.verify-login.example.xyz", {"suspicious", "high"}),
        ("http://secure-login.facebook.com.verify-account.xyz/login", {"high"}),
        ("http://faceb00k-login.com", {"high"}),
    ],
)
def test_expected_levels(url, allowed):
    assert analyze(url).level in allowed


@pytest.mark.parametrize("bad, code", [
    ("hello world", "invalid"),
    ("", "empty"),
    ("   ", "empty"),
    ("javascript:alert(1)", "scheme"),
    ("ftp://example.com/file", "scheme"),
    ("http://", "invalid"),
    ("localhost", "invalid"),
    ("http://exa mple.com", "invalid"),
    ("https://" + "a" * 3000 + ".com", "too_long"),
])
def test_invalid_input(bad, code):
    with pytest.raises(InvalidURL) as e:
        analyze(bad)
    assert e.value.code == code


# ---- Individual indicators ----
def ids(url):
    return {f.id for f in analyze(url).findings}


def test_long_url():
    assert "long_url" in ids("https://example.com/" + "a" * 100)


def test_ip_host():
    assert "ip_host" in ids("https://203.0.113.5/")


def test_keywords():
    assert "keywords" in ids("https://example.com/verify/account")


def test_subdomains():
    assert "subdomains" in ids("https://a.b.c.example.com/")


def test_at_symbol():
    assert "at_symbol" in ids("https://google.com@evil.example.xyz/")


def test_no_https():
    assert "no_https" in ids("http://example.com")
    assert "no_https" not in ids("https://example.com")


def test_brand_in_foreign_domain():
    assert "brand" in ids("https://paypal-support.example.com")


def test_genuine_brand_domains_are_clean():
    assert analyze("https://mail.google.com/mail").level == "low"
    assert analyze("https://www.facebook.com/").level == "low"
    assert analyze("https://www.google.com.eg/").level == "low"


def test_short_brand_inside_word_is_not_flagged():
    assert "brand" not in ids("https://snapple.com")


def test_missing_scheme_is_accepted_without_https_penalty():
    r = analyze("example.com/page")
    assert r.level == "low" and "no_scheme" in r.notes


def test_score_is_sum_of_findings():
    r = analyze("http://secure-login.facebook.com.verify-account.xyz/login")
    assert r.score == sum(f.points for f in r.findings)


def test_hyphens_digits_double_slash_punycode():
    assert "hyphens" in ids("https://my-secure-site.example.com")
    assert "digits" in ids("https://site12345.example.com")
    assert "double_slash" in ids("https://example.com/a//b")
    assert "punycode" in ids("https://xn--pple-43d.com")


# ---- Obfuscated IP addresses ----
@pytest.mark.parametrize("url", [
    "http://3232235777/login",      # decimal
    "http://0x7f000001/login",      # hex
    "http://0x7f.0.0.1/login",      # mixed hex
    "http://0300.0250.0.1/login",   # octal
    "http://[::1]/login",           # IPv6
])
def test_obfuscated_ip_is_flagged(url):
    r = analyze(url)
    assert "ip_host" in {f.id for f in r.findings}
    assert r.level == "high"


def test_real_domain_with_digits_is_not_an_ip():
    assert "ip_host" not in ids("https://123.example.com")
    assert "ip_host" not in ids("https://1password.com")


# ---- Unicode / homograph domains ----
def test_cyrillic_homograph_is_flagged_not_rejected():
    r = analyze("https://\u0430pple.com")        # Cyrillic "a" + "pple"
    found = {f.id for f in r.findings}
    assert {"punycode", "brand"} <= found
    assert r.level == "high"
    assert r.host.startswith("xn--")             # shown as punycode to the user


def test_typed_punycode_of_a_brand_is_flagged():
    assert "brand" in ids("https://xn--pple-43d.com")


def test_punycode_encoding_does_not_trigger_hyphen_or_digit_findings():
    found = ids("https://xn--pple-43d.com")
    assert "hyphens" not in found and "digits" not in found


def test_legit_unicode_domain_is_not_high_risk():
    assert analyze("https://\u0645\u0635\u0631.eg").level != "high"


def test_unencodable_unicode_host_is_invalid():
    with pytest.raises(InvalidURL):
        analyze("https://exa\ufdd0mple.com")      # Unicode non-character


# ---- Brand spoofing ----
def test_rn_looks_like_m():
    assert "brand" in ids("https://rnicrosoft.com")


def test_brand_in_userinfo_is_flagged():
    r = analyze("https://paypal.com@evil.example.xyz")
    assert {"at_symbol", "brand"} <= {f.id for f in r.findings}
    assert r.level == "high"


def test_real_site_with_userinfo_has_no_brand_finding():
    assert "brand" not in ids("https://user@paypal.com")


def test_known_legit_domains_not_flagged_as_brand():
    assert "brand" not in ids("https://login.microsoftonline.com")
    assert "brand" not in ids("https://myblog.github.io")


def test_brand_only_flagged_once():
    r = analyze("https://secure-login.facebook.com.verify-account.xyz/login")
    assert [f.id for f in r.findings].count("brand") == 1


# ---- API ----
@pytest.fixture
def client():
    return app.test_client()


def test_api_scan_ok(client):
    r = client.post("/scan", json={"url": "http://192.0.2.10/login"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["level"] == "high" and body["findings"]


def test_api_scan_empty(client):
    r = client.post("/scan", json={"url": ""})
    assert r.status_code == 400 and r.get_json()["error"] == "empty"


def test_api_scan_invalid(client):
    r = client.post("/scan", json={"url": "hello world"})
    assert r.status_code == 400 and r.get_json()["error"] == "invalid"


def test_api_bad_payloads(client):
    assert client.post("/scan", data="not json").status_code == 400
    assert client.post("/scan", json={"url": 123}).status_code == 400
    assert client.post("/scan", json={"url": ["x"]}).status_code == 400
    # valid JSON that is not an object must be a clean 400, never a 500
    assert client.post("/scan", json=[1, 2]).status_code == 400
    assert client.post("/scan", json="x").status_code == 400
    assert client.post("/scan", json=None).status_code == 400


def test_api_oversized_body(client):
    assert client.post("/scan", json={"url": "a" * 20000}).status_code == 413


def test_index_and_health(client):
    assert client.get("/").status_code == 200
    assert client.get("/health").get_json() == {"status": "ok"}
    assert client.get("/").headers["X-Frame-Options"] == "DENY"
    assert "unsafe-inline" not in client.get("/").headers["Content-Security-Policy"]


def test_static_assets_are_served_from_public(client):
    html = client.get("/").get_data(as_text=True)
    assert 'href="/style.css"' in html and 'src="/app.js"' in html
    assert client.get("/style.css").status_code == 200
    assert client.get("/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 404   # old path is gone


def test_vercel_config_is_valid_json():
    import json
    cfg = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vercel.json")))
    keys = {h["key"] for h in cfg["headers"][0]["headers"]}
    assert {"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} <= keys
