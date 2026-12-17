"""End-to-end smoke test: python tests/smoke_test.py  (uses a temporary database)."""
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["PHISHGUARD_DB"] = str(Path(tempfile.mkdtemp()) / "test.db")
os.environ["PHISHGUARD_ADMIN_PASSWORD"] = "Admin@12345"

from app import app  # noqa: E402

c = app.test_client()
ok = 0


def check(name, cond):
    global ok
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        sys.exit(1)
    ok += 1


def token(path="/login"):
    html = c.get(path).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


# CSRF protection
check("POST without CSRF token is rejected", c.post("/login", data={"email": "a@b.co", "password": "x"}).status_code == 400)

# registration + login (Module 1)
r = c.post("/register", data={"csrf": token("/register"), "name": "Test User", "email": "t@example.com", "password": "weak"})
check("weak password rejected", b"at least 8 characters" in r.data)
r = c.post("/register", data={"csrf": token("/register"), "name": "Test User", "email": "t@example.com", "password": "Strong123"}, follow_redirects=True)
check("registration works", b"Account created" in r.data)
check("scan page requires login", c.post("/scan", data={"csrf": token(), "url": "x.com"}).status_code == 302)
r = c.post("/login", data={"csrf": token(), "email": "t@example.com", "password": "bad"})
check("wrong password rejected", b"Incorrect email or password" in r.data)
r = c.post("/login", data={"csrf": token(), "email": "t@example.com", "password": "Strong123"}, follow_redirects=True)
check("login works", b"Check a website URL" in r.data)

# URL scan (Modules 2, 4, 5, 6)
r = c.post("/scan", data={"csrf": token("/"), "url": "http://paypa1-secure-login.xyz/verify"})
check("phishing URL redirects to result", r.status_code == 302)
page = c.get(r.headers["Location"]).get_data(as_text=True)
check("phishing URL flagged", "Phishing risk" in page and "imitates the brand" in page)
c.get("/lang/ta")
check("Tamil warning shown", "ஃபிஷிங்" in c.get(r.headers["Location"]).get_data(as_text=True))
c.get("/lang/en")
r2 = c.post("/scan", data={"csrf": token("/"), "url": "https://www.google.com"})
check("trusted domain is safe", "Safe" in c.get(r2.headers["Location"]).get_data(as_text=True))
r = c.post("/scan", data={"csrf": token("/"), "url": "javascript:alert(1)"}, follow_redirects=True)
check("invalid scheme rejected", b"valid URL" in r.data or b"http://" in r.data)

# QR scan (Module 3)
qr = ROOT / "samples" / "phishing_qr.png"
if qr.exists():
    with open(qr, "rb") as fh:
        r = c.post("/scan-qr", data={"csrf": token("/"), "qr": (fh, "phishing_qr.png")}, content_type="multipart/form-data")
    check("QR upload redirects to result", r.status_code == 302)
    check("QR phishing flagged", b"Phishing risk" in c.get(r.headers["Location"]).data)
r = c.post("/scan-qr", data={"csrf": token("/"), "qr": (__import__("io").BytesIO(b"not an image"), "x.png")}, content_type="multipart/form-data", follow_redirects=True)
check("non-image upload rejected", b"not a readable image" in r.data)

# PDF + history (Modules 7, 8)
pdf = c.get("/report/1.pdf")
check("PDF report generated", pdf.status_code == 200 and pdf.data[:4] == b"%PDF")
check("history lists scans", b"paypa1-secure-login.xyz" in c.get("/history").data)
check("another user's scan is hidden", c.get("/result/9999").status_code == 404)

# admin (Module 9)
check("normal user blocked from admin", c.get("/admin").status_code == 403)
c.post("/logout", data={"csrf": token("/")})
c.post("/login", data={"csrf": token(), "email": "admin@phishguard.ai", "password": "Admin@12345"})
page = c.get("/admin").get_data(as_text=True)
check("admin dashboard shows stats", "Total scans" in page and "t@example.com" in page)

# evaluation (Module 10)
check("evaluation page renders", b"Confusion matrix" in c.get("/evaluation").data)
print(f"\nAll {ok} checks passed.")
