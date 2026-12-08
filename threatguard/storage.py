"""Tiny SQLite history. Stores only a short preview of the input, never the full text."""
import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "data" / "threatguard.db"


def _conn():
    DB.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT DEFAULT CURRENT_TIMESTAMP,
                 input_type TEXT, preview TEXT, verdict TEXT, score INTEGER, category TEXT)""")
    return c


def save(text, r):
    with _conn() as c:
        c.execute("INSERT INTO scans(input_type,preview,verdict,score,category) VALUES(?,?,?,?,?)",
                  (r["input_type"], text[:200], r["verdict"], r["score"], r["category"]))


def history(limit=50):
    with _conn() as c:
        rows = [dict(x) for x in c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))]
        s = c.execute("SELECT COUNT(*) n, SUM(verdict='FAKE') f, SUM(verdict='SUSPICIOUS') s FROM scans").fetchone()
    return {"items": rows, "total": s["n"] or 0, "fake": s["f"] or 0, "suspicious": s["s"] or 0}


def clear():
    with _conn() as c:
        c.execute("DELETE FROM scans")
