"""PhishGuard AI - Flask web application."""
import io
import json
import os
import re
import secrets
import sqlite3
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import database as db
from detector import analyze
from qr_utils import ALLOWED_EXT, decode_qr
from upi_utils import analyze_upi
from report import build_pdf
from translations import LANGS, render_reason, t, verdict_text, warning_text

BASE = Path(__file__).parent
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB uploads
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def _secret_key():
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_file = BASE / "instance" / "secret.key"
    key_file.parent.mkdir(exist_ok=True)
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32))
    return key_file.read_text().strip()


# --- public deployment settings (Render sets the RENDER variable automatically) ---
ON_RENDER = bool(os.environ.get("RENDER"))
if ON_RENDER or os.environ.get("PHISHGUARD_HTTPS") == "1":
    app.config["SESSION_COOKIE_SECURE"] = True            # cookies only over HTTPS
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
if ON_RENDER and not os.environ.get("PHISHGUARD_ADMIN_PASSWORD"):
    # never run a public site with the default admin password
    raise RuntimeError("Set the PHISHGUARD_ADMIN_PASSWORD environment variable before deploying.")

app.secret_key = _secret_key()
db.init_db()

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ------------------------------------------------------------------ helpers
def get_db():
    if "db" not in g:
        g.db = db.connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@app.before_request
def load_user_and_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST" and not secrets.compare_digest(request.form.get("csrf", ""), session["csrf"]):
        abort(400, "Invalid or missing form token. Reload the page and try again.")
    g.user = None
    if session.get("user_id"):
        g.user = get_db().execute("SELECT id, name, email, role FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if g.user is None:
            session.pop("user_id", None)


@app.context_processor
def inject_helpers():
    lang = session.get("lang", "en")
    return {
        "lang": lang, "langs": LANGS, "csrf": session.get("csrf", ""),
        "t": lambda key: t(key, lang),
        "verdict_text": lambda label: verdict_text(label, lang),
        "warning_text": lambda label: warning_text(label, lang),
        "render_reason": lambda r: render_reason(r, lang),
    }


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            flash("Please log in first.", "warn")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if g.user["role"] != "admin":
            abort(403)
        return view(*a, **kw)
    return wrapped


def save_scan(input_type: str, details: dict) -> int:
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO scans (user_id, input_type, url, score, label, details) VALUES (?,?,?,?,?,?)",
        (g.user["id"], input_type, details["url"], details["score"], details["label"], json.dumps(details)))
    conn.commit()
    return cur.lastrowid


def get_scan_or_404(scan_id: int):
    row = get_db().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if row is None or (row["user_id"] != g.user["id"] and g.user["role"] != "admin"):
        abort(404)
    return row


# ------------------------------------------------------------------ pages
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lang/<code>")
def set_lang(code):
    if code in LANGS:
        session["lang"] = code
    ref = urlparse(request.referrer or "")
    target = ref.path if ref.netloc == request.host and ref.path else url_for("index")
    return redirect(target)


# ------------------------------------------------------------------ auth (Module 1)
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        error = None
        if not (2 <= len(name) <= 60):
            error = "Name must be 2-60 characters."
        elif not EMAIL_RE.match(email) or len(email) > 120:
            error = "Enter a valid email address."
        elif len(password) < 8 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
            error = "Password must be at least 8 characters and include a letter and a number."
        if error is None:
            try:
                conn = get_db()
                conn.execute("INSERT INTO users (name, email, password_hash) VALUES (?,?,?)",
                             (name, email, generate_password_hash(password)))
                conn.commit()
                flash("Account created. Please log in.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "An account with this email already exists."
        flash(error, "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            lang = session.get("lang", "en")
            session.clear()
            session["user_id"] = row["id"]
            session["lang"] = lang
            session["csrf"] = secrets.token_hex(16)
            return redirect(url_for("admin") if row["role"] == "admin" else url_for("index"))
        flash("Incorrect email or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    lang = session.get("lang", "en")
    session.clear()
    session["lang"] = lang
    return redirect(url_for("index"))


# ------------------------------------------------------------------ scanning (Modules 2-6)
@app.route("/scan", methods=["POST"])
@login_required
def scan_url():
    try:
        details = analyze(request.form.get("url", ""))
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))
    return redirect(url_for("result", scan_id=save_scan("url", details)))


@app.route("/scan-qr", methods=["POST"])
@login_required
def scan_qr():
    f = request.files.get("qr")
    if not f or not f.filename:
        flash("Choose a QR code image first.", "error")
        return redirect(url_for("index"))
    ext = f.filename.rsplit(".", 1)[-1].lower() if "." in f.filename else ""
    if ext not in ALLOWED_EXT:
        flash("Unsupported file type. Upload a PNG, JPG, WEBP or BMP image.", "error")
        return redirect(url_for("index"))
    try:
        payloads = decode_qr(f.read())
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))
    if not payloads:
        flash("No QR code could be read in that image. Try a sharper, closer photo.", "error")
        return redirect(url_for("index"))

    content = payloads[0].strip()
    if content.lower().startswith("upi:"):
        details = analyze_upi(content)
        if len(payloads) > 1:
            flash("The image has %d QR codes; the first one was analysed." % len(payloads), "warn")
        return redirect(url_for("result", scan_id=save_scan("qr", details)))
    if "://" in content and not content.lower().startswith(("http://", "https://")):
        flash("This QR code holds a non-web link (%s...). PhishGuard only analyses http/https links." % content[:30], "warn")
        return redirect(url_for("index"))
    try:
        details = analyze(content)
    except ValueError:
        flash("This QR code does not contain a web link, so there is nothing to analyse.", "warn")
        return redirect(url_for("index"))
    if len(payloads) > 1:
        flash("The image has %d QR codes; the first one was analysed." % len(payloads), "warn")
    return redirect(url_for("result", scan_id=save_scan("qr", details)))


@app.route("/result/<int:scan_id>")
@login_required
def result(scan_id):
    scan = get_scan_or_404(scan_id)
    return render_template("result.html", scan=scan, d=json.loads(scan["details"]))


@app.route("/report/<int:scan_id>.pdf")
@login_required
def report(scan_id):
    scan = get_scan_or_404(scan_id)
    owner = get_db().execute("SELECT name FROM users WHERE id=?", (scan["user_id"],)).fetchone()
    pdf = build_pdf(dict(scan), json.loads(scan["details"]), owner["name"] if owner else "")
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name=f"phishguard-report-{scan_id}.pdf")


# ------------------------------------------------------------------ history (Module 8)
@app.route("/history")
@login_required
def history():
    rows = get_db().execute(
        "SELECT id, input_type, url, score, label, created_at FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 200",
        (g.user["id"],)).fetchall()
    return render_template("history.html", rows=rows)


@app.route("/history/<int:scan_id>/delete", methods=["POST"])
@login_required
def delete_scan(scan_id):
    get_scan_or_404(scan_id)
    conn = get_db()
    conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    conn.commit()
    flash("Scan deleted.", "ok")
    return redirect(url_for("history"))


# ------------------------------------------------------------------ admin (Module 9)
@app.route("/admin")
@admin_required
def admin():
    conn = get_db()
    stats = {
        "users": conn.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0],
        "scans": conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
        "qr_scans": conn.execute("SELECT COUNT(*) FROM scans WHERE input_type='qr'").fetchone()[0],
    }
    by_label = {r["label"]: r["n"] for r in conn.execute("SELECT label, COUNT(*) n FROM scans GROUP BY label")}
    daily = conn.execute(
        "SELECT date(created_at) d, COUNT(*) n FROM scans WHERE created_at >= date('now','-6 days') GROUP BY d ORDER BY d").fetchall()
    users = conn.execute(
        "SELECT u.id, u.name, u.email, u.role, u.created_at, COUNT(s.id) scans "
        "FROM users u LEFT JOIN scans s ON s.user_id=u.id GROUP BY u.id ORDER BY u.id DESC LIMIT 100").fetchall()
    recent = conn.execute(
        "SELECT s.id, s.url, s.score, s.label, s.input_type, s.created_at, u.name FROM scans s "
        "JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 15").fetchall()
    return render_template("admin.html", stats=stats, by_label=by_label, daily=daily, users=users, recent=recent)


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    conn = get_db()
    target = conn.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if target is None or target["role"] == "admin":
        flash("That user cannot be deleted.", "error")
    else:
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
        flash("User and their scans were deleted.", "ok")
    return redirect(url_for("admin"))


# ------------------------------------------------------------------ evaluation (Module 10)
@app.route("/evaluation")
def evaluation():
    path = BASE / "metrics.json"
    metrics = json.loads(path.read_text()) if path.exists() else None
    from features import FEATURE_LABELS
    return render_template("evaluation.html", m=metrics, labels=FEATURE_LABELS)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def http_error(e):
    msg = {413: "That file is too large (max 4 MB)."}.get(e.code, getattr(e, "description", ""))
    return render_template("error.html", code=e.code, message=msg), e.code


if __name__ == "__main__":
    import os
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("PHISHGUARD_DEBUG") == "1")
