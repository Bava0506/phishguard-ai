"""Brand impersonation detection (Module 4).

Flags domains that either (a) contain a famous brand name but are NOT that brand's
official domain, or (b) are a near-miss spelling of the brand (paypa1, arnazon...).
"""
import re
from urlutils import split_host, is_ip

# brand keyword -> official registered domains
BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "google": ["google.com", "google.co.in", "gmail.com", "youtube.com", "goo.gl"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"],
    "twitter": ["twitter.com", "x.com"],
    "dropbox": ["dropbox.com"],
    "github": ["github.com", "github.io"],
    "flipkart": ["flipkart.com"],
    "paytm": ["paytm.com", "paytm.in"],
    "phonepe": ["phonepe.com"],
    "irctc": ["irctc.co.in"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com"],
    "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "uidai": ["uidai.gov.in"],
    "incometax": ["incometax.gov.in", "incometaxindia.gov.in"],
}

# Other well-known safe sites (not brand-protected, but trusted)
TRUSTED_EXTRA = {
    "wikipedia.org", "python.org", "stackoverflow.com", "mozilla.org", "bbc.com",
    "reddit.com", "zoho.com", "gov.in", "nic.in", "annauniv.edu", "mit.edu",
}

ALL_OFFICIAL = {d for ds in BRANDS.values() for d in ds} | TRUSTED_EXTRA

_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("4", "a")]


def _normalize_homoglyphs(s: str) -> str:
    for a, b in _HOMOGLYPHS:
        s = s.replace(a, b)
    return s


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_trusted(reg_domain: str) -> bool:
    if reg_domain in ALL_OFFICIAL:
        return True
    # gov.in / nic.in / edu style suffix trust
    return any(reg_domain.endswith("." + d) for d in ("gov.in", "nic.in", "edu.in", "ac.in")) and reg_domain.count(".") >= 2


def find_brand_impersonation(host: str):
    """Return None or {"brand", "kind": "keyword"|"lookalike", "official"}."""
    if is_ip(host):
        return None
    sub, reg, _tld = split_host(host)
    if is_trusted(reg):
        return None

    reg_label = reg.split(".")[0]
    tokens = [t for t in re.split(r"[^a-z0-9]+", host) if t]
    best = None

    for brand, official in BRANDS.items():
        # (b) near-miss spelling of the main label, e.g. paypa1.com, arnazon.in
        if reg_label != brand and len(brand) >= 5:
            norm = _normalize_homoglyphs(reg_label)
            limit = 1 if len(brand) < 8 else 2
            if norm == brand or levenshtein(norm, brand) <= limit:
                return {"brand": brand, "kind": "lookalike", "official": official[0]}
            # lookalike token inside a hyphenated label: paypa1-secure
            for part in reg_label.split("-"):
                p = _normalize_homoglyphs(part)
                if part != brand and (p == brand or levenshtein(p, brand) <= 1):
                    return {"brand": brand, "kind": "lookalike", "official": official[0]}

        # (a) brand keyword present somewhere in the host but domain is not official
        if brand in tokens or (len(brand) >= 6 and brand in host):
            best = best or {"brand": brand, "kind": "keyword", "official": official[0]}

    return best
