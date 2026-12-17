"""Train the Random Forest phishing-URL classifier and write evaluation metrics.

Usage:
    python train_model.py                       # trains on a built-in SYNTHETIC dataset (demo only)
    python train_model.py --csv dataset.csv     # trains on a REAL dataset (recommended for your report)

CSV format: two columns named  url,label   (label: 1/phishing/bad = phishing, 0/legitimate/good = safe)
Public datasets you can use: PhishTank (phishing URLs) + Tranco top-sites list (legitimate URLs),
or the Kaggle "Phishing Site URLs" / "Malicious URLs dataset".
"""
import argparse
import json
import random
import string
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import cross_val_score, train_test_split

from features import FEATURE_NAMES, extract_features, to_vector

BASE = Path(__file__).parent
MODEL_PATH = BASE / "model.joblib"
METRICS_PATH = BASE / "metrics.json"
rng = random.Random(42)

# ---------------------------------------------------------------- synthetic data
LEGIT_SITES = [
    "google.com", "youtube.com", "wikipedia.org", "amazon.in", "amazon.com", "flipkart.com",
    "microsoft.com", "github.com", "stackoverflow.com", "linkedin.com", "netflix.com",
    "paypal.com", "apple.com", "facebook.com", "instagram.com", "irctc.co.in", "sbi.co.in",
    "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com", "bbc.com", "reddit.com",
    "python.org", "mozilla.org", "zoho.com", "annauniv.edu", "incometax.gov.in", "uidai.gov.in",
    "dropbox.com", "whatsapp.com", "twitter.com", "medium.com", "nytimes.com", "thehindu.com",
    "ndtv.com", "swiggy.com", "zomato.com", "myntra.com", "hotstar.com",
]
WORDS = ["news", "blog", "shop", "learn", "photo", "travel", "food", "tech", "garden", "music",
         "sports", "health", "books", "movies", "design", "cloud", "data", "city", "green", "star",
         "river", "stone", "bright", "quick", "smart", "daily", "world", "prime", "nova", "pixel"]
PATH_WORDS = ["about", "contact", "products", "blog", "help", "support", "search", "careers",
              "docs", "pricing", "category", "item", "page", "article", "news", "home", "faq"]
TLDS_OK = ["com", "org", "net", "in", "co.in", "edu", "io", "info", "co.uk"]
TLDS_BAD = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "icu", "buzz", "cyou"]
BRANDS_FOR_PHISH = ["paypal", "google", "amazon", "microsoft", "apple", "facebook", "netflix", "sbi",
                    "hdfcbank", "icicibank", "axisbank", "paytm", "flipkart", "irctc", "instagram",
                    "whatsapp", "phonepe", "incometax", "uidai", "linkedin"]
BAD_WORDS = ["login", "verify", "secure", "update", "account", "signin", "confirm", "kyc", "billing",
              "wallet", "suspend", "unlock", "payment", "refund", "reward", "otp", "alert"]
FREE_HOSTS = ["weebly.com", "000webhostapp.com", "web.app", "firebaseapp.com", "github.io",
              "netlify.app", "vercel.app", "pages.dev", "herokuapp.com", "glitch.me"]


def rand_str(n, chars=string.ascii_lowercase + string.digits):
    return "".join(rng.choice(chars) for _ in range(n))


def rand_path(depth=None, words=PATH_WORDS):
    depth = rng.randint(0, 3) if depth is None else depth
    parts = [rng.choice(words) + (str(rng.randint(1, 99)) if rng.random() < 0.2 else "") for _ in range(depth)]
    p = "/" + "/".join(parts)
    if parts and rng.random() < 0.3:
        p += rng.choice([".html", ".php", "/"])
    return p


def legit_url():
    r = rng.random()
    scheme = "https" if rng.random() < 0.93 else "http"
    if r < 0.45:
        host = rng.choice(LEGIT_SITES)
        sub = rng.choice(["www.", "", "www.", "accounts.", "mail.", "support.", "m.", "help.", "login."])
        path = rand_path()
        if rng.random() < 0.12:  # legit pages can contain login/account words
            path = rng.choice(["/login", "/signin", "/account", "/account/settings", "/secure/checkout"])
        q = rng.choice(["", "", "", "?id=%d" % rng.randint(1, 9999), "?q=" + rng.choice(WORDS) + "&page=%d" % rng.randint(1, 5)])
        return f"{scheme}://{sub}{host}{path}{q}"
    host = rng.choice(WORDS) + rng.choice(["", "-", ""]) + rng.choice(WORDS)
    host += "." + rng.choice(TLDS_OK)
    sub = rng.choice(["www.", "", "www.", "blog.", "shop."])
    q = rng.choice(["", "", "?ref=%s" % rand_str(5), "?id=%d&lang=en" % rng.randint(1, 500)])
    return f"{scheme}://{sub}{host}{rand_path()}{q}"


def phish_url():
    brand = rng.choice(BRANDS_FOR_PHISH)
    bad = rng.choice(BAD_WORDS)
    r = rng.random()
    scheme = "https" if rng.random() < 0.55 else "http"
    tld = rng.choice(TLDS_BAD if rng.random() < 0.6 else TLDS_OK)
    path = rng.choice(["", "/", "/" + bad, "/" + bad + "/" + rand_str(rng.randint(4, 12)),
                       "/%s/%s.php" % (bad, rand_str(6)), "/wp-content/%s/%s.html" % (rand_str(5), bad)])
    q = rng.choice(["", "", "?session=" + rand_str(rng.randint(8, 24)), "?id=%d&token=%s" % (rng.randint(1000, 99999), rand_str(12))])
    if r < 0.18:   # brand as subdomain of an attacker domain
        return f"{scheme}://{brand}.com.{rng.choice([bad, rand_str(6)])}-{rand_str(4)}.{tld}{path}{q}"
    if r < 0.36:   # hyphenated brand
        return f"{scheme}://{brand}-{bad}{rng.choice(['', '-' + rand_str(3)])}.{tld}{path}{q}"
    if r < 0.50:   # IP address host
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        port = rng.choice(["", "", ":8080", ":8443"])
        return f"http://{ip}{port}/{brand}/{bad}{path}{q}"
    if r < 0.64:   # lookalike spelling
        look = brand.replace("o", "0", 1) if "o" in brand else brand.replace("l", "1", 1) if "l" in brand else brand + "x"
        look = look.replace("a", "4", 1) if rng.random() < 0.2 else look
        return f"{scheme}://{rng.choice(['', 'www.', 'secure.'])}{look}{rng.choice(['', '-' + bad])}.{rng.choice(TLDS_BAD + ['com', 'in'])}{path}{q}"
    if r < 0.76:   # free hosting abuse
        return f"https://{brand}-{bad}-{rand_str(3)}.{rng.choice(FREE_HOSTS)}{path}{q}"
    if r < 0.84:   # @ trick / hidden redirect
        return f"{scheme}://{brand}.com@{rand_str(8)}.{tld}/{bad}{q}"
    if r < 0.92:   # long, many subdomains, random
        subs = ".".join(rand_str(rng.randint(3, 7)) for _ in range(rng.randint(2, 4)))
        return f"{scheme}://{bad}.{subs}.{rand_str(rng.randint(8, 14))}.{tld}{path}{q}"
    host = f"xn--{brand}-{rand_str(4)}.{tld}"  # punycode
    return f"{scheme}://{host}{path}{q}"


def build_synthetic(n_per_class=6000, noise=0.03):
    rows = []
    for _ in range(n_per_class):
        rows.append((legit_url(), 0))
        rows.append((phish_url(), 1))
    # label noise so the demo metrics are not unrealistically perfect
    rows = [(u, (1 - y) if rng.random() < noise else y) for u, y in rows]
    return pd.DataFrame(rows, columns=["url", "label"])


# ---------------------------------------------------------------- dataset loading
def load_csv(path):
    df = pd.read_csv(path)
    df.columns = [c.strip().lower() for c in df.columns]
    if "url" not in df.columns or "label" not in df.columns:
        raise SystemExit("CSV must have columns: url,label")
    mapping = {"1": 1, "phishing": 1, "bad": 1, "malicious": 1, "0": 0, "legitimate": 0, "good": 0, "benign": 0, "safe": 0}
    df["label"] = df["label"].astype(str).str.strip().str.lower().map(mapping)
    return df.dropna(subset=["url", "label"]).astype({"label": int})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="path to a real dataset with url,label columns")
    ap.add_argument("--trees", type=int, default=200)
    args = ap.parse_args()

    if args.csv:
        df = load_csv(args.csv)
        source = f"Real dataset: {Path(args.csv).name}"
    else:
        df = build_synthetic()
        source = "SYNTHETIC demo dataset (generated by train_model.py) - replace with a real dataset for your final report"
    print(f"Dataset: {source} ({len(df)} rows)")

    X, y, skipped = [], [], 0
    for url, label in zip(df["url"], df["label"]):
        try:
            feats, _ = extract_features(str(url))
        except ValueError:
            skipped += 1
            continue
        X.append(to_vector(feats))
        y.append(int(label))
    X, y = np.array(X), np.array(y)
    print(f"Usable rows: {len(y)} (skipped {skipped} invalid URLs)")

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    rf = RandomForestClassifier(n_estimators=args.trees, max_depth=20, min_samples_leaf=2,
                                class_weight="balanced", n_jobs=-1, random_state=42)
    rf.fit(X_tr, y_tr)
    pred = rf.predict(X_te)

    cv = cross_val_score(RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_leaf=2,
                                                class_weight="balanced", n_jobs=-1, random_state=42),
                         X_tr, y_tr, cv=5, scoring="f1")
    tn, fp, fn, tp = confusion_matrix(y_te, pred, labels=[0, 1]).ravel()
    metrics = {
        "dataset": source,
        "total_rows": int(len(y)),
        "train_rows": int(len(y_tr)),
        "test_rows": int(len(y_te)),
        "n_trees": args.trees,
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "precision": round(precision_score(y_te, pred), 4),
        "recall": round(recall_score(y_te, pred), 4),
        "f1": round(f1_score(y_te, pred), 4),
        "cv_f1_mean": round(float(cv.mean()), 4),
        "cv_f1_std": round(float(cv.std()), 4),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "importances": sorted(
            [{"feature": n, "importance": round(float(i), 4)} for n, i in zip(FEATURE_NAMES, rf.feature_importances_)],
            key=lambda d: -d["importance"]),
        "is_synthetic": not bool(args.csv),
    }
    baseline = np.median(X_tr[y_tr == 0], axis=0).tolist()  # "typical safe URL" for explanations
    joblib.dump({"model": rf, "feature_names": FEATURE_NAMES, "baseline": baseline}, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2))
    print(json.dumps({k: v for k, v in metrics.items() if k != "importances"}, indent=2))
    print(f"Saved {MODEL_PATH.name} and {METRICS_PATH.name}")


if __name__ == "__main__":
    main()
