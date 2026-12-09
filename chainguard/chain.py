"""Minimal Ethereum JSON-RPC client for the ChainGuard contract.

Talks to the local Hardhat node directly. Hardhat keeps its test accounts
unlocked, so transactions are sent with eth_sendTransaction and signed by the
node itself.
"""
import json
import time

import requests
from eth_abi import decode, encode
from eth_utils import keccak, to_checksum_address

from . import config


class ChainError(RuntimeError):
    pass


class Chain:
    def __init__(self, deployment_file=None, rpc_url=None):
        path = deployment_file or config.DEPLOYMENT_FILE
        if not path.exists():
            raise ChainError(f"{path.name} not found. Deploy the contract first (start.ps1).")
        self.deployment = json.loads(path.read_text())
        self.rpc_url = rpc_url or config.RPC_URL
        self.address = self.deployment["address"]
        self.sender = self.deployment["deployer"]
        self.session = requests.Session()
        self._id = 0

        self.functions = {}
        for item in self.deployment["abi"]:
            if item["type"] != "function":
                continue
            in_types = [i["type"] for i in item["inputs"]]
            out_types = [o["type"] for o in item["outputs"]]
            signature = f"{item['name']}({','.join(in_types)})"
            self.functions[item["name"]] = (keccak(text=signature)[:4], in_types, out_types)

    # ---- raw RPC -----------------------------------------------------------
    def rpc(self, method, params=None):
        self._id += 1
        body = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or []}
        try:
            reply = self.session.post(self.rpc_url, json=body, timeout=30).json()
        except requests.RequestException as exc:
            raise ChainError(f"Cannot reach blockchain node at {self.rpc_url}: {exc}") from exc
        if "error" in reply:
            raise ChainError(reply["error"].get("message", str(reply["error"])))
        return reply["result"]

    def _calldata(self, name, args):
        selector, in_types, _ = self.functions[name]
        return "0x" + (selector + encode(in_types, list(args))).hex()

    # ---- contract access ---------------------------------------------------
    def call(self, name, *args):
        """Read-only contract call. Returns a tuple of decoded outputs."""
        raw = self.rpc("eth_call", [{"to": self.address, "data": self._calldata(name, args)}, "latest"])
        return decode(self.functions[name][2], bytes.fromhex(raw[2:]))

    def send(self, name, *args):
        """State-changing transaction. Waits for the receipt and returns it."""
        tx = {"from": self.sender, "to": self.address, "data": self._calldata(name, args)}
        tx_hash = self.rpc("eth_sendTransaction", [tx])
        for _ in range(600):
            receipt = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt:
                if int(receipt["status"], 16) != 1:
                    raise ChainError(f"Transaction {tx_hash} reverted")
                return receipt
            time.sleep(0.05)
        raise ChainError(f"Timed out waiting for transaction {tx_hash}")

    # ---- ChainGuard helpers ------------------------------------------------
    def is_deployed(self):
        return self.rpc("eth_getCode", [self.address, "latest"]) not in ("0x", "0x0")

    def block_number(self):
        return int(self.rpc("eth_blockNumber"), 16)

    def count(self):
        return self.call("count")[0]

    def log_alert(self, hash_hex, attack_type, confidence):
        """Store one alert hash. Returns id, tx hash, block, gas and latency."""
        start = time.perf_counter()
        receipt = self.send(
            "logAlert", bytes.fromhex(hash_hex), attack_type, round(confidence * 10000))
        latency_ms = (time.perf_counter() - start) * 1000
        # AlertLogged(uint256 indexed id, ...): topic[1] is the record id.
        chain_id = int(receipt["logs"][0]["topics"][1], 16)
        return {
            "chain_id": chain_id,
            "tx_hash": receipt["transactionHash"],
            "block_number": int(receipt["blockNumber"], 16),
            "gas_used": int(receipt["gasUsed"], 16),
            "latency_ms": latency_ms,
        }

    def all_hashes(self, page=500):
        """Every on-chain record as a list of (hash_hex, timestamp), by id."""
        total = self.count()
        out = []
        for start in range(0, total, page):
            hashes, stamps = self.call("getHashes", start, page)
            out.extend((h.hex(), int(t)) for h, t in zip(hashes, stamps))
        return out

    def record(self, chain_id):
        alert_hash, timestamp, reporter, confidence_bps, attack_type = self.call("getRecord", chain_id)
        return {
            "alert_hash": alert_hash.hex(),
            "timestamp": int(timestamp),
            "reporter": to_checksum_address(reporter),
            "confidence": confidence_bps / 10000,
            "attack_type": attack_type,
        }
