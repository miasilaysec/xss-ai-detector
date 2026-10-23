import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).parent / "data" / "chat.db"

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    text TEXT NOT NULL,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP
);
"""

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute(CREATE_TABLE_SQL)
        conn.commit()
    finally:
        conn.close()

def add_message(role: str, text: str):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute("INSERT INTO messages (role, text, ts) VALUES (?, ?, ?)",
                    (role, text, datetime.utcnow().isoformat()))
        conn.commit()
    finally:
        conn.close()

def get_history(limit: int = 200):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute("SELECT role, text, ts FROM messages ORDER BY id DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        # return in chronological order
        rows.reverse()
        return [{"role": r[0], "text": r[1], "ts": r[2]} for r in rows]
    finally:
        conn.close()

