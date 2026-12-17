"""UPI payment-link analysis for QR codes (extension of Module 3).

upi://pay?pa=<vpa>&pn=<name>&am=<amount>&tn=<note> is a payment deep link, not a web page.
Like the URL detector this is static: nothing is opened or paid. Rules are heuristic.
"""
import re
from urllib.parse import parse_qs, unquote, urlparse

VPA_RE = re.compile(r"^[A-Za-z0-9.\-_]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}$")
KNOWN_HANDLES = {
    "ybl", "ibl", "axl", "okaxis", "oksbi", "okhdfcbank", "okicici", "paytm", "apl", "upi",
    "sbi", "hdfcbank", "icici", "axisbank", "kotak", "pnb", "boi", "cnrb", "unionbank",
    "idfcbank", "indus", "yesbank", "fbl", "aubank", "rbl", "airtel", "jio",
}
BAD_WORDS = ["refund", "reward", "cashback", "lottery", "prize", "kyc", "gift", "claim",
             "bonus", "winner", "offer", "verify", "support", "helpline"]


def parse_upi(content: str):
    """Return dict of lowercase params plus 'action', or None if not a upi:// link."""
    if not content.lower().startswith("upi:"):
        return None
    p = urlparse(content)
    q = {k.lower(): unquote(v[0]) for k, v in parse_qs(p.query).items() if v}
    q["action"] = (p.netloc or p.path.strip("/")).lower()
    return q


def _label(score):
    return "phishing" if score >= 65 else "suspicious" if score >= 35 else "safe"


def analyze_upi(content: str) -> dict:
    q = parse_upi(content.strip())
    if q is None:
        raise ValueError("Not a UPI link.")
    pa, pn, am, tn = q.get("pa", ""), q.get("pn", ""), q.get("am", ""), q.get("tn", "")
    score, reasons = 0, []

    def add(code, pts, **params):
        nonlocal score
        score += pts
        reasons.append({"code": code, "params": params})

    if q["action"] != "pay":
        add("upi_not_pay", 40, action=q["action"] or "?")
    if not VPA_RE.match(pa):
        add("upi_bad_vpa", 35)
    else:
        handle = pa.split("@")[1].lower()
        if handle not in KNOWN_HANDLES:
            add("upi_unknown_handle", 10, handle=handle)
    if not pn:
        add("upi_no_name", 10)
    if am:
        add("upi_amount", 25, amount=am)
    hits = sorted({w for w in BAD_WORDS if w in (pn + " " + tn).lower()})
    if hits:
        add("upi_bad_words", 35, words=", ".join(hits))

    score = min(100, score)
    reasons.append({"code": "upi_notice", "params": {"payee": pn or pa or "?"}})
    return {
        "url": content[:300], "host": pa, "registered_domain": pa.split("@")[-1] if "@" in pa else "",
        "score": score, "label": _label(score), "ml_probability": 0.0, "brand": None,
        "trusted": False, "reasons": reasons, "factors": [], "features": {},
        "upi": {"pa": pa, "pn": pn, "am": am, "tn": tn},
    }
