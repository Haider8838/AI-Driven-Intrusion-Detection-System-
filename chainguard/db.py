"""Off-chain alert store (SQLite). Holds the full alert details."""
import json
import sqlite3

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_id      INTEGER UNIQUE,      -- record id in the smart contract
    timestamp     TEXT NOT NULL,
    src_ip        TEXT NOT NULL,
    dst_ip        TEXT NOT NULL,
    protocol      TEXT NOT NULL,
    service       TEXT NOT NULL,
    attack_type   TEXT NOT NULL,
    confidence    REAL NOT NULL,
    record_index  INTEGER NOT NULL,    -- row of the replayed dataset record
    true_label    TEXT,                -- dataset ground truth (not hashed)
    tx_hash       TEXT,
    block_number  INTEGER,
    gas_used      INTEGER,
    latency_ms    REAL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
-- Demo only: copies of rows taken before the tamper demo changes them,
-- so the demo can be undone. A real attacker leaves no such copy.
CREATE TABLE IF NOT EXISTS tamper_backup (
    alert_id INTEGER PRIMARY KEY, action TEXT NOT NULL, row_json TEXT
);
"""

ALERT_COLUMNS = (
    "chain_id", "timestamp", "src_ip", "dst_ip", "protocol", "service",
    "attack_type", "confidence", "record_index", "true_label", "tx_hash",
    "block_number", "gas_used", "latency_ms",
)


def connect(path=None):
    conn = sqlite3.connect(path or config.DB_FILE, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _bind_to_deployment(conn)
    return conn


def _bind_to_deployment(conn):
    """Start a clean store when the contract has been redeployed.

    The local Hardhat chain lives in memory, so a restarted node is an empty
    chain. Alerts anchored to the previous chain cannot be verified against
    the new one and are cleared.
    """
    if not config.DEPLOYMENT_FILE.exists():
        return
    deployment = json.loads(config.DEPLOYMENT_FILE.read_text())
    current = f"{deployment['address']}@{deployment.get('deployedAt', '')}"
    stored = get_meta(conn, "deployment")
    if stored == current:
        return
    if conn.execute("SELECT 1 FROM alerts LIMIT 1").fetchone():
        print("New contract deployment found: clearing alerts from the previous chain.")
    reset(conn)
    set_meta(conn, "deployment", current)
    conn.commit()


def get_meta(conn, key, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(conn, key, value):
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))


def insert_alert(conn, alert):
    marks = ", ".join("?" for _ in ALERT_COLUMNS)
    cur = conn.execute(
        f"INSERT INTO alerts ({', '.join(ALERT_COLUMNS)}) VALUES ({marks})",
        [alert.get(c) for c in ALERT_COLUMNS])
    return cur.lastrowid


def all_alerts(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id")]


def reset(conn):
    conn.executescript("DELETE FROM alerts; DELETE FROM meta; DELETE FROM tamper_backup;"
                       "DELETE FROM sqlite_sequence WHERE name = 'alerts';")
    conn.commit()
