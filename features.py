"""Lexical feature extraction for the Random Forest URL classifier (Module 2)."""
import math
import re
from urlutils import parse_url, split_host, is_ip, URL_SHORTENERS
from brand import find_brand_impersonation, is_trusted

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking", "confirm",
    "password", "wallet", "suspend", "unlock", "alert", "billing", "invoice", "payment",
    "free", "bonus", "gift", "claim", "kyc", "otp", "reward", "refund",
]
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "zip",
    "country", "loan", "men", "icu", "buzz", "rest", "monster", "cyou", "sbs",
}

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "num_dots",
    "num_hyphens_host", "num_digits", "digit_ratio", "has_at", "num_subdomains",
    "is_ip", "is_https", "has_port", "num_suspicious_words", "suspicious_tld",
    "is_shortener", "has_punycode", "num_special_chars", "double_slash_in_path",
    "host_entropy", "brand_in_host", "num_params", "path_depth",
]

FEATURE_LABELS = {
    "url_length": "Overall URL length",
    "host_length": "Domain name length",
    "path_length": "Path length",
    "query_length": "Query-string length",
    "num_dots": "Number of dots",
    "num_hyphens_host": "Hyphens in domain",
    "num_digits": "Digits in URL",
    "digit_ratio": "Share of digits in URL",
    "has_at": "'@' symbol in URL",
    "num_subdomains": "Number of subdomains",
    "is_ip": "IP address instead of domain",
    "is_https": "Uses HTTPS",
    "has_port": "Unusual port number",
    "num_suspicious_words": "Suspicious keywords (login, verify...)",
    "suspicious_tld": "Risky domain ending (TLD)",
    "is_shortener": "URL shortener",
    "has_punycode": "Punycode / disguised characters",
    "num_special_chars": "Special characters",
    "double_slash_in_path": "Hidden '//' redirect in path",
    "host_entropy": "Randomness of domain name",
    "brand_in_host": "Brand name in a non-official domain",
    "num_params": "Number of query parameters",
    "path_depth": "Folder depth of path",
}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_features(raw_url: str):
    """Return (feature_dict, context_dict). Raises ValueError for invalid URLs."""
    url, parsed, host = parse_url(raw_url)
    sub, reg, tld = split_host(host)
    path = parsed.path or ""
    query = parsed.query or ""
    lower = url.lower()

    words_found = sorted({w for w in SUSPICIOUS_WORDS if w in lower})
    brand = find_brand_impersonation(host)
    digits = sum(ch.isdigit() for ch in url)

    f = {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": host.count("."),
        "num_hyphens_host": host.count("-"),
        "num_digits": digits,
        "digit_ratio": round(digits / max(len(url), 1), 4),
        "has_at": int("@" in (parsed.netloc or "") or "@" in path),
        "num_subdomains": len(sub),
        "is_ip": int(is_ip(host)),
        "is_https": int(parsed.scheme == "https"),
        "has_port": int(parsed.port not in (None, 80, 443)),
        "num_suspicious_words": len(words_found),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_shortener": int(reg in URL_SHORTENERS),
        "has_punycode": int("xn--" in host),
        "num_special_chars": len(re.findall(r"[?=&%_~#]", url)),
        "double_slash_in_path": int("//" in path),
        "host_entropy": round(_entropy(host), 4),
        "brand_in_host": int(brand is not None),
        "num_params": len([p for p in query.split("&") if p]),
        "path_depth": len([p for p in path.split("/") if p]),
    }
    ctx = {
        "url": url,
        "host": host,
        "registered_domain": reg,
        "tld": tld,
        "brand": brand,
        "suspicious_words": words_found,
        "trusted": is_trusted(reg),
    }
    return f, ctx


def to_vector(feature_dict):
    return [float(feature_dict[n]) for n in FEATURE_NAMES]
