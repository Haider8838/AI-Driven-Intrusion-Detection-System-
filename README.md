# ChainGuard

Blockchain-secured audit trail for AI-based network intrusion detection.

A machine learning model classifies network traffic. Every attack alert is
hashed with SHA-256 and the hash is written to a smart contract. The full alert
stays in a local database. A verifier recomputes each hash and compares it with
the chain, so any edit, deletion or forged alert in the database is flagged.

## Run

Requirements: Python 3.10+, Node.js 18+, Windows PowerShell.

```powershell
.\start.ps1
```

The script installs packages on first run, starts a local Hardhat blockchain,
deploys the contract, trains the model if needed, and opens the dashboard at
http://127.0.0.1:5000. If PowerShell blocks the script, run
`powershell -ExecutionPolicy Bypass -File .\start.ps1`.

## Demo steps

1. **Replay 25 records** (or **Start live replay**). Dataset traffic goes
   through the model; each attack alert appears as `VERIFIED`.
2. **Edit a random alert**. The banner turns red and the row shows `TAMPERED`.
3. **Delete a random alert**. The row shows `DELETED`: the chain still holds
   the hash, the database no longer holds the alert.
4. **Insert a fake alert**. The row shows `UNANCHORED`: no on-chain record.
5. **Details** on any row shows the on-chain hash next to the recomputed hash.
6. **Undo tampering** restores the database for the next demo.

## How it works

```
NSL-KDD record ──> Random Forest ──> alert ──> SHA-256 ──┬──> SQLite (full alert)
                                                         └──> ChainGuard.sol (hash + metadata)

Verifier: recompute SHA-256 of each SQLite alert, compare with the on-chain hash
```

| Layer | File | What it does |
|---|---|---|
| AI detection | `chainguard/train.py`, `chainguard/detector.py` | Random Forest on NSL-KDD, 5 classes: Normal, DoS, Probe, R2L, U2R. The detector replays test-set traffic and raises an alert for every record not classified Normal. |
| Hashing | `chainguard/hashing.py` | SHA-256 over a canonical JSON of timestamp, source IP, target IP, protocol, service, attack type, confidence, record index. |
| Blockchain | `contracts/ChainGuard.sol`, `chainguard/chain.py` | Append-only record list. Only authorized IDS nodes can write. No function edits or removes a record. Emits `AlertLogged`. |
| Off-chain store | `chainguard/db.py` | SQLite database `alerts.db` with the full alert and its transaction hash, block, gas and latency. |
| Verification | `chainguard/verify.py` | Compares every database alert with every on-chain record. |
| Dashboard | `chainguard/app.py` | Flask page with live alerts, status, model metrics and blockchain overhead. |
| Tamper demo | `chainguard/tamper.py` | Edits, deletes or forges alerts in SQLite only. |

### Verification statuses

| Status | Meaning |
|---|---|
| `VERIFIED` | Recomputed hash equals the on-chain hash. |
| `TAMPERED` | The alert exists but a hashed field was changed. |
| `DELETED` | The chain has a record whose alert is missing from the database. |
| `UNANCHORED` | The database has an alert with no on-chain record. |

## Command line

Run these from the project folder while the Hardhat node is up.

```powershell
.venv\Scripts\python -m chainguard.train              # train and evaluate the model
.venv\Scripts\python -m chainguard.detector --count 200   # replay traffic, log alerts
.venv\Scripts\python -m chainguard.verify             # exit code 1 if tampering is found
.venv\Scripts\python -m chainguard.tamper edit --id 3 --field src_ip
.venv\Scripts\python -m chainguard.tamper delete
.venv\Scripts\python -m chainguard.tamper forge
.venv\Scripts\python -m chainguard.tamper restore
npx hardhat test                                      # smart contract tests
```

## Results

Model: Random Forest, 200 trees, trained on KDDTrain+ (125,973 records) and
tested on KDDTest+ (22,544 records). Full report in `models/metrics.json`.

| | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Attack vs normal | 76.06% | 96.73% | 59.98% | 74.05% |
| 5-class, macro average | 75.12% | 83.61% | 49.41% | 50.00% |

KDDTest+ contains attack types that are absent from the training file, which
is why recall is far lower than precision, mainly for R2L and U2R. This is the
standard, harder NSL-KDD split, not a random split of one file.

Blockchain overhead on the local Hardhat network:

| Measure | Value |
|---|---|
| Contract deployment | 815,789 gas |
| Logging one alert | about 123,700 gas |
| Cost per alert at 20 gwei | about 0.0025 ETH |
| Logging latency | about 8 ms average |

The dashboard shows these figures live for the current run.

## Limits of the prototype

- The chain is a local Hardhat test network with one node and instant mining.
  It lives in memory: restarting the node gives an empty chain, and
  `start.ps1` then starts with an empty alert database.
- Traffic is replayed from the dataset. NSL-KDD has no IP addresses, so source
  and target IPs are synthetic and stable per record.
- The node signs transactions with an unlocked Hardhat test account. A real
  deployment needs a private key held by the IDS node.
- Latency and cost on a public network would be much higher than shown here.
