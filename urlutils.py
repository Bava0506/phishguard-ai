"""URL parsing helpers shared by the feature extractor and brand detector.

IMPORTANT: PhishGuard never opens or fetches the URL it analyses. All analysis is
static (lexical), so scanning a malicious link is safe for the server.
"""
import ipaddress
from urllib.parse import urlparse

# Second-level labels used in country-code domains (example.co.in, example.com.au)
MULTI_PART_SLD = {"co", "com", "org", "net", "gov", "ac", "edu", "nic"}

# Free hosting / site-builder domains: the "registered domain" is one label deeper,
# because anyone can create <anything>.weebly.com
HOSTING_SUFFIXES = {
    "weebly.com", "000webhostapp.com", "web.app", "firebaseapp.com", "github.io",
    "blogspot.com", "wixsite.com", "netlify.app", "vercel.app", "pages.dev",
    "herokuapp.com", "glitch.me", "webflow.io", "myshopify.com", "wordpress.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
}


def normalize_url(raw: str) -> str:
    raw = (raw or "").strip().strip("\"'")
    if not raw:
        raise ValueError("Please enter a URL.")
    if len(raw) > 2048:
        raise ValueError("URL is too long (max 2048 characters).")
    if any(c.isspace() for c in raw):
        raise ValueError("URL must not contain spaces.")
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def parse_url(raw: str):
    """Return (normalized_url, ParseResult, hostname). Raises ValueError if invalid."""
    url = normalize_url(raw)
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        _ = parsed.port  # validates the port
    except ValueError:
        raise ValueError("That does not look like a valid URL.")
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// links can be analysed.")
    if not host or ("." not in host and not is_ip(host)):
        raise ValueError("That does not look like a valid URL.")
    return url, parsed, host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_host(host: str):
    """Return (subdomain_labels, registered_domain, tld)."""
    if is_ip(host):
        return [], host, ""
    labels = host.split(".")
    if len(labels) < 2:
        return [], host, labels[-1]
    tld = labels[-1]
    two = ".".join(labels[-2:])
    if two in HOSTING_SUFFIXES and len(labels) >= 3:
        return labels[:-3], ".".join(labels[-3:]), tld
    if len(labels) >= 3 and labels[-2] in MULTI_PART_SLD and len(tld) == 2:
        return labels[:-3], ".".join(labels[-3:]), tld
    return labels[:-2], two, tld
