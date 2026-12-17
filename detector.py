"""Detection engine: Random Forest + brand analysis -> risk score + explanation (Modules 2, 4, 5)."""
import threading
from pathlib import Path

import joblib
import numpy as np

from features import FEATURE_LABELS, FEATURE_NAMES, extract_features, to_vector

MODEL_PATH = Path(__file__).parent / "model.joblib"
_bundle = None
_lock = threading.Lock()


def _load():
    global _bundle
    with _lock:
        if _bundle is None:
            if not MODEL_PATH.exists():
                raise RuntimeError("model.joblib not found. Run:  python train_model.py")
            _bundle = joblib.load(MODEL_PATH)
    return _bundle


def _label(score: int) -> str:
    if score >= 65:
        return "phishing"
    if score >= 35:
        return "suspicious"
    return "safe"


def _reasons(f: dict, ctx: dict) -> list:
    r = []
    if ctx["trusted"]:
        r.append({"code": "trusted", "params": {}})
    if ctx["brand"]:
        code = "brand_lookalike" if ctx["brand"]["kind"] == "lookalike" else "brand_keyword"
        r.append({"code": code, "params": {"brand": ctx["brand"]["brand"], "official": ctx["brand"]["official"]}})
    if f["is_ip"]:
        r.append({"code": "ip_host", "params": {}})
    if f["is_shortener"]:
        r.append({"code": "shortener", "params": {}})
    if f["has_punycode"]:
        r.append({"code": "punycode", "params": {}})
    if f["has_at"]:
        r.append({"code": "at_symbol", "params": {}})
    if f["suspicious_tld"]:
        r.append({"code": "suspicious_tld", "params": {"tld": ctx["tld"]}})
    if f["num_suspicious_words"] >= 2 and not ctx["trusted"]:
        r.append({"code": "suspicious_words", "params": {"words": ", ".join(ctx["suspicious_words"][:5])}})
    if f["num_subdomains"] >= 3:
        r.append({"code": "many_subdomains", "params": {}})
    if f["num_hyphens_host"] >= 3:
        r.append({"code": "many_hyphens", "params": {}})
    if f["digit_ratio"] > 0.3:
        r.append({"code": "many_digits", "params": {}})
    if f["has_port"]:
        r.append({"code": "port", "params": {}})
    if f["double_slash_in_path"]:
        r.append({"code": "double_slash", "params": {}})
    if not f["is_https"] and not ctx["trusted"]:
        r.append({"code": "no_https", "params": {}})
    if f["url_length"] > 75 and not ctx["trusted"]:
        r.append({"code": "long_url", "params": {}})
    if not r:
        r.append({"code": "no_issues", "params": {}})
    return r


def _factor_contributions(model, vec, baseline, base_prob, top=5):
    """Local explanation by occlusion: how much does the phishing probability drop when each
    feature is replaced by its value in a typical safe URL?"""
    rows = []
    for i in range(len(vec)):
        m = list(vec)
        m[i] = baseline[i]
        rows.append(m)
    probs = model.predict_proba(np.array(rows))[:, 1]
    out = []
    for i, p in enumerate(probs):
        delta = base_prob - float(p)
        if delta > 0.005 and vec[i] != baseline[i]:
            out.append({
                "feature": FEATURE_NAMES[i],
                "label": FEATURE_LABELS[FEATURE_NAMES[i]],
                "value": round(float(vec[i]), 3),
                "impact": round(delta * 100, 1),
            })
    out.sort(key=lambda d: -d["impact"])
    return out[:top]


def analyze(raw_url: str) -> dict:
    """Analyse a URL. Raises ValueError if it is not a valid http(s) URL."""
    bundle = _load()
    model, baseline = bundle["model"], bundle["baseline"]

    f, ctx = extract_features(raw_url)
    vec = to_vector(f)
    ml_prob = float(model.predict_proba(np.array([vec]))[0][1])

    score = ml_prob * 100
    brand = ctx["brand"]
    if f["is_shortener"]:
        score = max(score, 40)
    if brand:
        score = max(score, 70 if brand["kind"] == "lookalike" else 60)
    if f["is_ip"] and f["num_suspicious_words"]:
        score = max(score, 65)
    if ctx["trusted"]:
        score = min(score, 8)
    score = int(round(min(100, max(0, score))))

    return {
        "url": ctx["url"],
        "host": ctx["host"],
        "registered_domain": ctx["registered_domain"],
        "score": score,
        "label": _label(score),
        "ml_probability": round(ml_prob, 4),
        "brand": brand,
        "trusted": ctx["trusted"],
        "reasons": _reasons(f, ctx),
        "factors": _factor_contributions(model, vec, baseline, ml_prob) if ml_prob > 0.2 else [],
        "features": f,
    }
