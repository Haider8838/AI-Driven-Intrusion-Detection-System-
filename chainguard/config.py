"""Paths and settings shared by every ChainGuard module."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "models"
TRAIN_FILE = DATA_DIR / "KDDTrain+.txt"
TEST_FILE = DATA_DIR / "KDDTest+.txt"
MODEL_FILE = MODEL_DIR / "ids_model.joblib"
METRICS_FILE = MODEL_DIR / "metrics.json"

DB_FILE = Path(os.environ.get("CHAINGUARD_DB", ROOT / "alerts.db"))
DEPLOYMENT_FILE = ROOT / "deployment.json"
RPC_URL = os.environ.get("CHAINGUARD_RPC", "http://127.0.0.1:8545")

DATASET_URLS = {
    TRAIN_FILE: "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt",
    TEST_FILE: "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt",
}

# Used only to turn gas into an indicative cost figure on the dashboard.
GAS_PRICE_GWEI = float(os.environ.get("CHAINGUARD_GAS_PRICE_GWEI", "20"))

RANDOM_SEED = 42
