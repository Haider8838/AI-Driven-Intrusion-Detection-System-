"""Replay dataset traffic through the model and log every attack alert.

For each replayed record:  model -> alert -> SHA-256 -> SQLite + smart contract.

Run:  python -m chainguard.detector --count 200
"""
import argparse
import random
import threading
from datetime import datetime, timezone

import joblib
import numpy as np

from . import config, data, db
from .chain import Chain
from .hashing import alert_hash

_lock = threading.Lock()
_cache = {}


def _resources():
    """Model and shuffled replay stream, loaded once per process."""
    if not _cache:
        if not config.MODEL_FILE.exists():
            raise RuntimeError("Model not trained yet. Run: python -m chainguard.train")
        test = data.load_test()
        order = np.random.default_rng(config.RANDOM_SEED).permutation(len(test))
        _cache["model"] = joblib.load(config.MODEL_FILE)
        _cache["test"] = test
        _cache["order"] = order
    return _cache["model"], _cache["test"], _cache["order"]


def simulated_addresses(record_index):
    """NSL-KDD has no IP addresses, so the replay assigns stable synthetic ones."""
    rng = random.Random(record_index)
    first = rng.choice([45, 62, 91, 103, 141, 185, 193, 212])
    src = f"{first}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    dst = f"10.0.{rng.randint(0, 3)}.{rng.randint(2, 254)}"
    return src, dst


def process(count, chain=None, conn=None):
    """Replay the next `count` traffic records. Returns a summary dict."""
    with _lock:
        model, test, order = _resources()
        chain = chain or Chain()
        own_conn = conn is None
        conn = conn or db.connect()
        try:
            cursor = int(db.get_meta(conn, "cursor", 0))
            picked = [int(order[(cursor + i) % len(order)]) for i in range(count)]
            batch = test.iloc[picked]

            probabilities = model.predict_proba(batch[data.FEATURES])
            classes = model.classes_
            best = probabilities.argmax(axis=1)

            new_alerts = []
            for position, record_index in enumerate(picked):
                attack_type = str(classes[best[position]])
                if attack_type == "Normal":
                    continue
                row = batch.iloc[position]
                src_ip, dst_ip = simulated_addresses(record_index)
                alert = {
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": str(row["protocol_type"]),
                    "service": str(row["service"]),
                    "attack_type": attack_type,
                    "confidence": round(float(probabilities[position, best[position]]), 4),
                    "record_index": record_index,
                    "true_label": str(row["label"]),
                }
                # The chain write comes first: an alert is only stored
                # off-chain once its hash is anchored.
                alert.update(chain.log_alert(
                    alert_hash(alert), attack_type, alert["confidence"]))
                alert["id"] = db.insert_alert(conn, alert)
                db.set_meta(conn, "cursor", cursor + position + 1)
                conn.commit()
                new_alerts.append(alert)

            db.set_meta(conn, "cursor", cursor + count)
            processed = int(db.get_meta(conn, "processed", 0)) + count
            db.set_meta(conn, "processed", processed)
            conn.commit()
            return {"replayed": count, "alerts": len(new_alerts), "processed_total": processed}
        finally:
            if own_conn:
                conn.close()


def main():
    parser = argparse.ArgumentParser(description="Replay traffic and log alerts on-chain")
    parser.add_argument("--count", type=int, default=100, help="traffic records to replay")
    args = parser.parse_args()
    summary = process(args.count)
    print(f"Replayed {summary['replayed']} records -> {summary['alerts']} alerts logged on-chain")


if __name__ == "__main__":
    main()
