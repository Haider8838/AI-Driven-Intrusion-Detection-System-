"""Integrity verification: compare the off-chain alert store with the chain.

Status of each alert:
  VERIFIED    recomputed hash equals the on-chain hash
  TAMPERED    the alert exists off-chain but its hash no longer matches
  DELETED     the chain holds a record whose off-chain alert is gone
  UNANCHORED  an off-chain alert with no matching on-chain record (forged)

Run:  python -m chainguard.verify
"""
from . import db
from .chain import Chain
from .hashing import alert_hash

VERIFIED, TAMPERED, DELETED, UNANCHORED = "VERIFIED", "TAMPERED", "DELETED", "UNANCHORED"


def verify_all(chain=None, conn=None):
    """Return (results, summary). `results` is ordered oldest first."""
    chain = chain or Chain()
    own_conn = conn is None
    conn = conn or db.connect()
    try:
        rows = db.all_alerts(conn)
    finally:
        if own_conn:
            conn.close()

    on_chain = chain.all_hashes()
    by_chain_id = {}
    results = []

    for row in rows:
        chain_id = row["chain_id"]
        if chain_id is None or not 0 <= chain_id < len(on_chain) or chain_id in by_chain_id:
            results.append({**row, "status": UNANCHORED, "computed_hash": alert_hash(row),
                            "chain_hash": None})
        else:
            by_chain_id[chain_id] = row

    for chain_id, (chain_hash, chain_time) in enumerate(on_chain):
        row = by_chain_id.get(chain_id)
        if row is None:
            results.append({"id": None, "chain_id": chain_id, "status": DELETED,
                            "computed_hash": None, "chain_hash": chain_hash,
                            "chain_time": chain_time})
            continue
        computed = alert_hash(row)
        results.append({**row, "status": VERIFIED if computed == chain_hash else TAMPERED,
                        "computed_hash": computed, "chain_hash": chain_hash,
                        "chain_time": chain_time})

    results.sort(key=lambda r: (r["chain_id"] if r["chain_id"] is not None else 10**12,
                                r["id"] or 0))
    summary = {s: sum(r["status"] == s for r in results)
               for s in (VERIFIED, TAMPERED, DELETED, UNANCHORED)}
    summary["on_chain"] = len(on_chain)
    summary["off_chain"] = len(rows)
    summary["intact"] = summary[VERIFIED] == len(results)
    return results, summary


def main():
    results, summary = verify_all()
    for r in results:
        if r["status"] != VERIFIED:
            print(f"  {r['status']:<10} chain id {r['chain_id']}  db id {r['id']}")
    print(f"On-chain records: {summary['on_chain']}   off-chain alerts: {summary['off_chain']}")
    print(f"Verified {summary[VERIFIED]}  Tampered {summary[TAMPERED]}  "
          f"Deleted {summary[DELETED]}  Unanchored {summary[UNANCHORED]}")
    print("RESULT: audit trail intact" if summary["intact"] else "RESULT: TAMPERING DETECTED")
    raise SystemExit(0 if summary["intact"] else 1)


if __name__ == "__main__":
    main()
