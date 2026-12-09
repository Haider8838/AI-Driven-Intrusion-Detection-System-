"""Tamper demo: act like an attacker with full access to the alert database.

Every action here touches only SQLite. The chain is never changed, which is
why verification catches each one.

Run:  python -m chainguard.tamper edit|delete|forge|restore [--id N]
"""
import argparse
import json
import random
from datetime import datetime, timezone

from . import db

EDITS = {
    # field -> function producing a plausible "cover-up" value
    "attack_type": lambda row: "Probe" if row["attack_type"] != "Probe" else "DoS",
    "src_ip": lambda row: "192.168.1.10",
    "confidence": lambda row: round(max(0.0, row["confidence"] - 0.3), 4),
    "timestamp": lambda row: "2020-01-01T00:00:00.000+00:00",
}


def _pick(conn, alert_id):
    if alert_id is not None:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    else:
        rows = conn.execute("SELECT * FROM alerts WHERE chain_id IS NOT NULL").fetchall()
        row = random.choice(rows) if rows else None
    if row is None:
        raise ValueError("No such alert to tamper with")
    return dict(row)


def _backup(conn, row, action):
    conn.execute("INSERT OR IGNORE INTO tamper_backup (alert_id, action, row_json) VALUES (?, ?, ?)",
                 (row["id"], action, json.dumps(row)))


def edit(conn, alert_id=None, field=None, value=None):
    """Change one field of a stored alert."""
    row = _pick(conn, alert_id)
    field = field or "attack_type"
    if field not in EDITS:
        raise ValueError(f"Field must be one of {sorted(EDITS)}")
    if value in (None, ""):
        value = EDITS[field](row)
    elif field == "confidence":
        value = float(value)
    _backup(conn, row, "edit")
    conn.execute(f"UPDATE alerts SET {field} = ? WHERE id = ?", (value, row["id"]))
    conn.commit()
    return {"action": "edit", "id": row["id"], "field": field, "old": row[field], "new": value}


def delete(conn, alert_id=None):
    """Remove a stored alert completely."""
    row = _pick(conn, alert_id)
    _backup(conn, row, "delete")
    conn.execute("DELETE FROM alerts WHERE id = ?", (row["id"],))
    conn.commit()
    return {"action": "delete", "id": row["id"], "chain_id": row["chain_id"]}


def forge(conn):
    """Insert a fake alert that was never written to the chain."""
    fake = {
        "chain_id": None,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "src_ip": "203.0.113.66", "dst_ip": "10.0.0.5", "protocol": "tcp",
        "service": "http", "attack_type": "DoS", "confidence": 0.99,
        "record_index": -1, "true_label": None, "tx_hash": None,
        "block_number": None, "gas_used": None, "latency_ms": None,
    }
    new_id = db.insert_alert(conn, fake)
    conn.execute("INSERT INTO tamper_backup (alert_id, action, row_json) VALUES (?, 'forge', NULL)",
                 (new_id,))
    conn.commit()
    return {"action": "forge", "id": new_id}


def restore(conn):
    """Undo everything the demo changed."""
    backups = conn.execute("SELECT * FROM tamper_backup").fetchall()
    for backup in backups:
        conn.execute("DELETE FROM alerts WHERE id = ?", (backup["alert_id"],))
        if backup["action"] != "forge":
            row = json.loads(backup["row_json"])
            columns = list(row)
            conn.execute(
                f"INSERT INTO alerts ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
                [row[c] for c in columns])
    conn.execute("DELETE FROM tamper_backup")
    conn.commit()
    return {"action": "restore", "restored": len(backups)}


def main():
    parser = argparse.ArgumentParser(description="Tamper with the off-chain alert store")
    parser.add_argument("action", choices=["edit", "delete", "forge", "restore"])
    parser.add_argument("--id", type=int, help="alert id (default: random)")
    parser.add_argument("--field", choices=sorted(EDITS), help="field to edit")
    parser.add_argument("--value", help="new value (default: automatic)")
    args = parser.parse_args()

    conn = db.connect()
    if args.action == "edit":
        print(edit(conn, args.id, args.field, args.value))
    elif args.action == "delete":
        print(delete(conn, args.id))
    elif args.action == "forge":
        print(forge(conn))
    else:
        print(restore(conn))
    print("Now run: python -m chainguard.verify")


if __name__ == "__main__":
    main()
