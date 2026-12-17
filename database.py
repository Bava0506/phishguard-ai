"""SQLite storage for users and scan history (Modules 1, 8, 9)."""
import os
import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash

DB_PATH = Path(os.environ.get("PHISHGUARD_DB", Path(__file__).parent / "instance" / "phishguard.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    input_type TEXT NOT NULL CHECK (input_type IN ('url','qr')),
    url TEXT NOT NULL,
    score INTEGER NOT NULL,
    label TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, id DESC);
"""


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = connect()
    conn.executescript(SCHEMA)
    has_admin = conn.execute("SELECT 1 FROM users WHERE role='admin'").fetchone()
    if not has_admin:
        pw = os.environ.get("PHISHGUARD_ADMIN_PASSWORD", "Admin@12345")
        conn.execute("INSERT OR IGNORE INTO users (name, email, password_hash, role) VALUES (?,?,?,'admin')",
                     ("Administrator", "admin@phishguard.ai", generate_password_hash(pw)))
        conn.commit()
        print("Created default admin  ->  admin@phishguard.ai  (change this password!)")
    conn.close()
