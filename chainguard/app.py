"""ChainGuard dashboard (Flask).

Run:  python -m chainguard.app      then open http://127.0.0.1:5000
"""
import json

from flask import Flask, jsonify, render_template, request

from . import config, db, detector, tamper
from .chain import Chain, ChainError
from .verify import verify_all

app = Flask(__name__)
MAX_ROWS = 300


def _metrics():
    if config.METRICS_FILE.exists():
        return json.loads(config.METRICS_FILE.read_text())
    return None


def _overhead(rows):
    anchored = [r for r in rows if r.get("gas_used")]
    if not anchored:
        return None
    total_gas = sum(r["gas_used"] for r in anchored)
    latencies = sorted(r["latency_ms"] for r in anchored)
    avg_gas = total_gas / len(anchored)
    return {
        "transactions": len(anchored),
        "avg_gas": round(avg_gas),
        "total_gas": total_gas,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 1),
        "median_latency_ms": round(latencies[len(latencies) // 2], 1),
        "max_latency_ms": round(latencies[-1], 1),
        "gas_price_gwei": config.GAS_PRICE_GWEI,
        "avg_cost_eth": round(avg_gas * config.GAS_PRICE_GWEI * 1e-9, 6),
    }


@app.errorhandler(ChainError)
def chain_error(exc):
    return jsonify({"error": str(exc)}), 503


@app.errorhandler(ValueError)
@app.errorhandler(RuntimeError)
def bad_request(exc):
    return jsonify({"error": str(exc)}), 400


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/state")
def state():
    chain = Chain()
    if not chain.is_deployed():
        raise ChainError("Contract not found on the node. The node was restarted: run start.ps1 again.")
    conn = db.connect()
    try:
        results, summary = verify_all(chain, conn)
        processed = int(db.get_meta(conn, "processed", 0))
    finally:
        conn.close()
    newest_first = results[::-1]
    # Problems are always sent, even when they are older than the row limit.
    shown = newest_first[:MAX_ROWS] + [
        r for r in newest_first[MAX_ROWS:] if r["status"] != "VERIFIED"]
    return jsonify({
        "summary": summary,
        "processed": processed,
        "alerts": shown,
        "overhead": _overhead(results),
        "metrics": _metrics(),
        "chain": {
            "address": chain.address,
            "reporter": chain.sender,
            "chain_id": chain.deployment["chainId"],
            "block": chain.block_number(),
            "rpc": chain.rpc_url,
            "deploy_gas": int(chain.deployment["deployGasUsed"]),
        },
    })


@app.post("/api/detect")
def detect():
    count = int((request.get_json(silent=True) or {}).get("count", 25))
    if not 1 <= count <= 500:
        raise ValueError("count must be between 1 and 500")
    return jsonify(detector.process(count))


@app.post("/api/tamper")
def tamper_route():
    body = request.get_json(silent=True) or {}
    action = body.get("action")
    conn = db.connect()
    try:
        if action == "edit":
            result = tamper.edit(conn, body.get("id"), body.get("field"), body.get("value"))
        elif action == "delete":
            result = tamper.delete(conn, body.get("id"))
        elif action == "forge":
            result = tamper.forge(conn)
        elif action == "restore":
            result = tamper.restore(conn)
        else:
            raise ValueError("action must be edit, delete, forge or restore")
    finally:
        conn.close()
    return jsonify(result)


def main():
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)


if __name__ == "__main__":
    main()
