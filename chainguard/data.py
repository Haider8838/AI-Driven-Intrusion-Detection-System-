"""NSL-KDD loading: column names, attack-category mapping, download."""
import urllib.request

import pandas as pd

from . import config

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
COLUMNS = FEATURES + ["label", "difficulty"]

CATEGORY = {"normal": "Normal"}
CATEGORY.update(dict.fromkeys(
    ["back", "land", "neptune", "pod", "smurf", "teardrop", "apache2",
     "udpstorm", "processtable", "worm", "mailbomb"], "DoS"))
CATEGORY.update(dict.fromkeys(
    ["satan", "ipsweep", "nmap", "portsweep", "mscan", "saint"], "Probe"))
CATEGORY.update(dict.fromkeys(
    ["guess_passwd", "ftp_write", "imap", "phf", "multihop", "warezmaster",
     "warezclient", "spy", "xlock", "xsnoop", "snmpguess", "snmpgetattack",
     "httptunnel", "sendmail", "named"], "R2L"))
CATEGORY.update(dict.fromkeys(
    ["buffer_overflow", "loadmodule", "rootkit", "perl", "sqlattack",
     "xterm", "ps"], "U2R"))

CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]


def ensure_dataset():
    """Download NSL-KDD if the files are not already in data/."""
    config.DATA_DIR.mkdir(exist_ok=True)
    for path, url in config.DATASET_URLS.items():
        if not path.exists() or path.stat().st_size == 0:
            print(f"Downloading {path.name} ...")
            urllib.request.urlretrieve(url, path)


def load(path):
    """Return a DataFrame with the 41 features plus 'label' and 'category'."""
    df = pd.read_csv(path, header=None, names=COLUMNS)
    unknown = sorted(set(df["label"]) - set(CATEGORY))
    if unknown:
        raise ValueError(f"Unmapped attack labels in {path.name}: {unknown}")
    df["category"] = df["label"].map(CATEGORY)
    return df


def load_train():
    ensure_dataset()
    return load(config.TRAIN_FILE)


def load_test():
    ensure_dataset()
    return load(config.TEST_FILE)
