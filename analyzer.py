"""PhishGuard analysis engine.

Static, rule-based analysis of a URL *string*. The scanned page is never
opened, downloaded or executed.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Tunable configuration (weights and thresholds - Section 7.1 of the doc)
# --------------------------------------------------------------------------
WEIGHTS = {
    "long_url": 1,          # > LONG_URL
    "very_long_url": 2,     # > VERY_LONG_URL (replaces long_url)
    "ip_host": 4,
    "keyword": 1,           # per distinct keyword
    "keyword_cap": 4,
    "many_subdomains": 1,   # >= 2 subdomains
    "excess_subdomains": 2, # >= 3 subdomains (replaces many_subdomains)
    "at_symbol": 3,
    "hyphens": 1,           # >= 2 hyphens in host
    "digits": 1,            # >= 4 digits in host
    "double_slash": 1,      # '//' inside the path
    "no_https": 1,
    "brand_mismatch": 4,
    "punycode": 2,
}
LONG_URL = 75
VERY_LONG_URL = 120
SUSPICIOUS_FROM = 3   # score 0-2  -> low
HIGH_FROM = 6         # score 3-5  -> suspicious, 6+ -> high

KEYWORDS = [
    "login", "signin", "verify", "secure", "update", "account", "password",
    "confirm", "banking", "wallet", "suspend", "unlock", "billing", "payment",
]

# brand -> legitimate registered domains
BRANDS = {
    "facebook": {"facebook.com", "fb.com", "fbcdn.net", "messenger.com"},
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.com.eg", "goo.gl", "gmail.com", "youtube.com",
               "gstatic.com", "googleusercontent.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com",
                  "office365.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.eg"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "twitter": {"twitter.com", "x.com"},
    "ebay": {"ebay.com"},
    "dropbox": {"dropbox.com"},
    "github": {"github.com", "github.io", "githubusercontent.com"},
    "instapay": {"instapay.eg"},
    "vodafone": {"vodafone.com", "vodafone.com.eg"},
}

# Common two-level public suffixes (so "bbc.co.uk" -> registered domain bbc.co.uk)
SECOND_LEVEL = {
    "co.uk", "org.uk", "ac.uk", "com.eg", "org.eg", "edu.eg", "gov.eg",
    "com.au", "co.jp", "co.in", "com.br", "com.sa", "co.za",
}

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "$": "s", "@": "a"})

# Non-Latin letters that look like Latin ones (Cyrillic / Greek homographs)
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ԛ": "q", "ԝ": "w",
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t",
})

MAX_URL_LENGTH = 2048


class InvalidURL(ValueError):
    """Raised when the input is not a usable URL. `code` is a stable key."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Finding:
    id: str
    points: int
    en: str
    ar: str


@dataclass
class Result:
    url: str
    host: str
    score: int
    level: str  # low | suspicious | high
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "host": self.host,
            "score": self.score,
            "level": self.level,
            "findings": [f.__dict__ for f in self.findings],
            "notes": self.notes,
        }


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$|^xn--[a-z0-9-]+$")


def _parse(raw: str) -> tuple[str, "urlparse", bool, str, str]:
    """Validate and normalise input.

    Returns (url, parsed, scheme_was_added, ascii_host, unicode_host).
    """
    if raw is None or not raw.strip():
        raise InvalidURL("empty")
    url = raw.strip()
    if len(url) > MAX_URL_LENGTH:
        raise InvalidURL("too_long")
    if re.search(r"\s", url) or any(ord(c) < 32 for c in url):
        raise InvalidURL("invalid")

    added = False
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", url)
    has_scheme = bool(m) and url[m.end():m.end() + 2] == "//"
    if has_scheme:
        if m.group(1).lower() not in ("http", "https"):
            raise InvalidURL("scheme")
    elif m and m.group(1).lower() in ("javascript", "data", "file", "vbscript", "mailto"):
        raise InvalidURL("scheme")
    else:
        url = "https://" + url  # user typed "example.com/login"
        added = True

    try:
        p = urlparse(url)
        host = p.hostname
        p.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError:
        raise InvalidURL("invalid")
    if not host:
        raise InvalidURL("invalid")

    host = host.rstrip(".")
    ascii_host = host
    if not host.isascii():  # internationalised domain name -> punycode
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise InvalidURL("invalid")
    elif "xn--" in host:    # typed as punycode -> decode for the brand check
        try:
            host = host.encode("ascii").decode("idna")
        except UnicodeError:
            pass            # keep the raw form
    if not _is_ip(ascii_host):
        labels = ascii_host.split(".")
        if len(labels) < 2 or not all(_LABEL.match(l) for l in labels):
            raise InvalidURL("invalid")
    return url, p, added, ascii_host, host


_NUM_LABEL = re.compile(r"^(0x[0-9a-f]+|[0-9]+)$")


def _is_ip(host: str) -> bool:
    """True for real IPs and for browser-accepted obfuscated IPv4 forms
    (e.g. 3232235777, 0x7f000001, 0x7f.0.0.1, 0300.0250.0.1)."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.rstrip(".").split(".")
    return 1 <= len(labels) <= 4 and all(_NUM_LABEL.match(l) for l in labels)


def _split_host(host: str) -> tuple[list[str], str]:
    """Return (subdomain labels, registered domain)."""
    labels = host.rstrip(".").split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL else 2
    n = min(n, len(labels))
    return labels[:-n], ".".join(labels[-n:])


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9$@]+", text.lower()) if t]


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------
def analyze(raw_url: str) -> Result:
    url, p, scheme_added, host, host_unicode = _parse(raw_url)
    host = host.lower()
    findings: list[Finding] = []
    notes: list[str] = []

    def add(id_, pts, en, ar):
        findings.append(Finding(id_, pts, en, ar))

    if scheme_added:
        notes.append("no_scheme")

    # 1. Unusually long URL
    n = len(url)
    if n > VERY_LONG_URL:
        add("long_url", WEIGHTS["very_long_url"],
            f"The URL is very long ({n} characters); attackers hide the real destination inside long links.",
            f"الرابط طويل جداً ({n} حرف)؛ المهاجمون بيخبّوا الوجهة الحقيقية جوه الروابط الطويلة.")
    elif n > LONG_URL:
        add("long_url", WEIGHTS["long_url"],
            f"The URL is unusually long ({n} characters).",
            f"الرابط أطول من المعتاد ({n} حرف).")

    # 2. IP address instead of a domain
    is_ip = _is_ip(host)
    if is_ip:
        add("ip_host", WEIGHTS["ip_host"],
            "The link uses a raw IP address instead of a domain name; legitimate services rarely do this.",
            "الرابط بيستخدم عنوان IP بدل اسم دومين، والخدمات الحقيقية نادراً ما بتعمل كده.")

    # 3. Sensitive keywords (host + path + query)
    toks = _tokens(host + " " + p.path + " " + (p.query or ""))
    hits = []
    for kw in KEYWORDS:
        if any(t == kw or (len(kw) >= 5 and t.startswith(kw)) for t in toks):
            hits.append(kw)
    if hits:
        pts = min(len(hits) * WEIGHTS["keyword"], WEIGHTS["keyword_cap"])
        add("keywords", pts,
            "Contains sensitive keywords often used to pressure users: " + ", ".join(hits) + ".",
            "فيه كلمات حساسة بتُستخدم للضغط على المستخدم: " + "، ".join(hits) + ".")

    # 4. Too many subdomains
    subs, registered = ([], host) if is_ip else _split_host(host)
    if len(subs) >= 3:
        add("subdomains", WEIGHTS["excess_subdomains"],
            f"Too many subdomains ({len(subs)}); this is used to imitate a trusted brand. The real domain is «{registered}».",
            f"subdomains كتير ({len(subs)})، وده بيُستخدم لتقليد براند موثوق. الدومين الحقيقي هو «{registered}».")
    elif len(subs) == 2:
        add("subdomains", WEIGHTS["many_subdomains"],
            f"Several subdomains ({len(subs)}). The real domain is «{registered}».",
            f"فيه أكتر من subdomain ({len(subs)}). الدومين الحقيقي هو «{registered}».")

    # 5. Special characters
    if "@" in p.netloc:
        add("at_symbol", WEIGHTS["at_symbol"],
            "Contains «@» before the host: everything before it is ignored by the browser, a common disguise trick.",
            "فيه «@» قبل اسم الموقع؛ المتصفح بيتجاهل اللي قبلها، وده أسلوب تمويه معروف.")
    if not is_ip:
        plain = ".".join(l for l in host.split(".") if not l.startswith("xn--"))
        if plain.count("-") >= 2:
            add("hyphens", WEIGHTS["hyphens"],
                "The domain contains several hyphens.", "الدومين فيه شرطات (-) كتير.")
        if sum(c.isdigit() for c in plain) >= 4:
            add("digits", WEIGHTS["digits"],
                "The domain contains many digits.", "الدومين فيه أرقام كتير.")
        if host.startswith("xn--") or ".xn--" in host:
            add("punycode", WEIGHTS["punycode"],
                "The domain uses punycode (xn--) / non-English characters, which can hide look-alike letters.",
                "الدومين بيستخدم punycode (xn--) أو حروف غير إنجليزية، وممكن يخبّي حروف شبيهة بالحروف العادية.")
    if "//" in p.path:
        add("double_slash", WEIGHTS["double_slash"],
            "Contains «//» inside the path, which can be used to confuse the real destination.",
            "فيه «//» جوه المسار، وممكن يُستخدم لتشتيت الوجهة الحقيقية.")

    # 6. No HTTPS (only when the user actually typed http://)
    if p.scheme == "http":
        add("no_https", WEIGHTS["no_https"],
            "Not using HTTPS (weak sign: HTTPS alone does not prove a site is safe).",
            "مش بيستخدم HTTPS (علامة ضعيفة، لأن HTTPS لوحده مش دليل أمان).")

    # 7. Brand name inside a different domain / look-alike
    brand_found = False
    if not is_ip:
        brand_found = _brand_check(host_unicode, registered, add)
    # Brand used as fake "user" part:  https://paypal.com@evil.xyz
    if not brand_found and p.username:
        _brand_check(p.username.lower(), registered, add)

    score = sum(f.points for f in findings)
    level = "high" if score >= HIGH_FROM else "suspicious" if score >= SUSPICIOUS_FROM else "low"
    return Result(url=url, host=host, score=score, level=level, findings=findings, notes=notes)


def _lookalike_forms(text: str) -> list[str]:
    """Normalised variants of `text` used to catch spoofed spellings."""
    base = text.translate(CONFUSABLES).translate(LEET)
    return [base, base.replace("rn", "m").replace("vv", "w")]


def _brand_check(host: str, registered: str, add) -> bool:
    """Adds a 'brand' finding if `host` imitates a brand. Returns True if added."""
    host = host.lower()
    plain_host = host.translate(CONFUSABLES)       # exact spelling, Latin look-alikes folded
    host_tokens = _tokens(plain_host)
    variants = _lookalike_forms(host)
    variant_tokens = [[t for t in _tokens(v)] for v in variants]
    for brand, legit in BRANDS.items():
        if registered in legit:
            continue  # genuine domain (including its subdomains)
        if len(brand) >= 6:  # long brands: substring match is safe
            exact = brand in plain_host
            lookalike = any(brand in v for v in variants)
        else:                # short brands: whole-token match only (avoid "snapple")
            exact = brand in host_tokens
            lookalike = any(brand in toks for toks in variant_tokens)
        if exact:
            add("brand", WEIGHTS["brand_mismatch"],
                f"Uses the name «{brand}» but the real domain is «{registered}», not an official {brand} domain.",
                f"بيستخدم اسم «{brand}» لكن الدومين الحقيقي «{registered}» وليس دومين {brand} الرسمي.")
            return True
        if lookalike:
            add("brand", WEIGHTS["brand_mismatch"],
                f"Looks like a spoof of «{brand}» (look-alike spelling); the real domain is «{registered}».",
                f"شكله تقليد لـ «{brand}» (كتابة مشابهة)؛ الدومين الحقيقي «{registered}».")
            return True
    return False
