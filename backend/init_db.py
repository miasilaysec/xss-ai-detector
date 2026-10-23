"""
backend/init_db.py — DÜZELTİLMİŞ VERSİYON
Değişiklik: scans tablosuna "status" kolonu eklendi; migration için _ensure_column kullanılıyor.
"""
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).parent
DB_DIR = BASE_DIR / "data"
DB_PATH = DB_DIR / "app.db"

CREATE_TABLE_SCANS = """
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    url          TEXT NOT NULL,
    scan_type    TEXT,
    risk_score   REAL,
    detected     TEXT,
    status       TEXT NOT NULL DEFAULT 'pending',
    timestamp    DATETIME DEFAULT CURRENT_TIMESTAMP
);
"""

CREATE_TABLE_USERS = """
CREATE TABLE IF NOT EXISTS users (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    email              TEXT UNIQUE,
    username           TEXT,
    password_hash      TEXT,
    temp_password_hash TEXT,
    role               TEXT NOT NULL DEFAULT 'user',
    email_verified     INTEGER NOT NULL DEFAULT 0,
    created_at         DATETIME DEFAULT CURRENT_TIMESTAMP
);
"""

CREATE_TABLE_SESSIONS = """
CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,
    token      TEXT NOT NULL UNIQUE,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
"""


def _ensure_column(cur, table: str, column: str, col_def: str) -> None:
    """Kolon yoksa ekle — mevcut veriye dokunmaz."""
    cur.execute(f"PRAGMA table_info({table})")
    existing = [row[1] for row in cur.fetchall()]
    if column not in existing:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")
        print(f"[init_db] '{table}.{column}' kolonu eklendi.")


def init_db():
    DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute(CREATE_TABLE_SCANS)
        cur.execute(CREATE_TABLE_USERS)
        cur.execute(CREATE_TABLE_SESSIONS)

        # Mevcut DB'ye eksik kolonları ekle (migration)
        _ensure_column(cur, "scans", "status", "TEXT NOT NULL DEFAULT 'pending'")
        _ensure_column(cur, "scans", "risk_score", "REAL")
        _ensure_column(cur, "scans", "scan_type", "TEXT")

        # users tablosunda eski şemadan kalanlar için
        _ensure_column(cur, "users", "email", "TEXT")
        _ensure_column(cur, "users", "username", "TEXT")
        _ensure_column(cur, "users", "password_hash", "TEXT")
        _ensure_column(cur, "users", "temp_password_hash", "TEXT")
        _ensure_column(cur, "users", "role", "TEXT NOT NULL DEFAULT 'user'")
        _ensure_column(cur, "users", "email_verified", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(cur, "users", "created_at", "DATETIME DEFAULT CURRENT_TIMESTAMP")

        conn.commit()
        print("[init_db] DB hazır.")
    finally:
        conn.close()


def main():
    init_db()
    print(f"Initialized database at: {DB_PATH}")


if __name__ == "__main__":
    main()
