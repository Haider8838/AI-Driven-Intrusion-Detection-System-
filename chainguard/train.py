"""Train the intrusion classifier on NSL-KDD and write the evaluation report.

Run:  python -m chainguard.train
"""
import json
import time

import joblib
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix,
                             precision_recall_fscore_support)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

from . import config, data


def build_model():
    encode = ColumnTransformer(
        [("cat", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1),
          data.CATEGORICAL)],
        remainder="passthrough",
    )
    forest = RandomForestClassifier(
        n_estimators=200, n_jobs=-1, random_state=config.RANDOM_SEED)
    return Pipeline([("encode", encode), ("forest", forest)])


def evaluate(model, test):
    start = time.perf_counter()
    predicted = model.predict(test[data.FEATURES])
    predict_seconds = time.perf_counter() - start
    actual = test["category"]

    def prf(y_true, y_pred, **kw):
        p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, zero_division=0, **kw)
        return p, r, f

    # Binary view: any attack class vs. Normal.
    actual_bin = actual != "Normal"
    predicted_bin = predicted != "Normal"
    bp, br, bf = prf(actual_bin, predicted_bin, average="binary")

    mp, mr, mf = prf(actual, predicted, average="macro", labels=data.CLASSES)
    wp, wr, wf = prf(actual, predicted, average="weighted", labels=data.CLASSES)
    cp, cr, cf = prf(actual, predicted, average=None, labels=data.CLASSES)
    support = actual.value_counts()

    return {
        "dataset": "NSL-KDD (train: KDDTrain+, test: KDDTest+)",
        "model": "RandomForestClassifier(n_estimators=200)",
        "train_rows": None,
        "test_rows": int(len(test)),
        "predict_ms_per_record": round(predict_seconds / len(test) * 1000, 4),
        "binary": {
            "accuracy": round(accuracy_score(actual_bin, predicted_bin), 4),
            "precision": round(bp, 4), "recall": round(br, 4), "f1": round(bf, 4),
        },
        "multiclass": {
            "accuracy": round(accuracy_score(actual, predicted), 4),
            "macro": {"precision": round(mp, 4), "recall": round(mr, 4), "f1": round(mf, 4)},
            "weighted": {"precision": round(wp, 4), "recall": round(wr, 4), "f1": round(wf, 4)},
        },
        "per_class": {
            name: {"precision": round(float(cp[i]), 4), "recall": round(float(cr[i]), 4),
                   "f1": round(float(cf[i]), 4), "support": int(support.get(name, 0))}
            for i, name in enumerate(data.CLASSES)
        },
        "confusion_matrix": {
            "labels": data.CLASSES,
            "rows_actual_cols_predicted":
                confusion_matrix(actual, predicted, labels=data.CLASSES).tolist(),
        },
    }


def main():
    train = data.load_train()
    test = data.load_test()
    print(f"Training on {len(train)} records, testing on {len(test)} ...")

    model = build_model()
    start = time.perf_counter()
    model.fit(train[data.FEATURES], train["category"])
    train_seconds = time.perf_counter() - start

    metrics = evaluate(model, test)
    metrics["train_rows"] = int(len(train))
    metrics["train_seconds"] = round(train_seconds, 2)

    config.MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump(model, config.MODEL_FILE)
    config.METRICS_FILE.write_text(json.dumps(metrics, indent=2))

    b, m = metrics["binary"], metrics["multiclass"]
    print(f"Attack vs normal : accuracy {b['accuracy']}  precision {b['precision']}  "
          f"recall {b['recall']}  F1 {b['f1']}")
    print(f"5-class          : accuracy {m['accuracy']}  macro-F1 {m['macro']['f1']}  "
          f"weighted-F1 {m['weighted']['f1']}")
    print(f"Saved {config.MODEL_FILE.name} and {config.METRICS_FILE.name}")


if __name__ == "__main__":
    main()
