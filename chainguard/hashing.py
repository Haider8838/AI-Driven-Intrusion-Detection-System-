"""Canonical SHA-256 hash of an alert.

The same fields, in the same order and format, are hashed when the alert is
created and again every time it is verified. Any change to a hashed field
produces a different digest.
"""
import hashlib
import json

HASHED_FIELDS = (
    "timestamp", "src_ip", "dst_ip", "protocol", "service",
    "attack_type", "confidence", "record_index",
)


def canonical(alert):
    """Deterministic JSON text for the hashed fields of an alert."""
    payload = {
        "timestamp": str(alert["timestamp"]),
        "src_ip": str(alert["src_ip"]),
        "dst_ip": str(alert["dst_ip"]),
        "protocol": str(alert["protocol"]),
        "service": str(alert["service"]),
        "attack_type": str(alert["attack_type"]),
        # Fixed 4 decimals so the float survives a round trip through SQLite.
        "confidence": f"{float(alert['confidence']):.4f}",
        "record_index": int(alert["record_index"]),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def alert_hash(alert):
    """Hex SHA-256 digest (64 chars, no 0x prefix)."""
    return hashlib.sha256(canonical(alert).encode("utf-8")).hexdigest()
