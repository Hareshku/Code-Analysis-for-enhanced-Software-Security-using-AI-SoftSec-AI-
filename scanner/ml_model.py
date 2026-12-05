import os
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict

FEATURE_COLUMNS = [
    "dangerous_functions", "dangerous_imports", "hardcoded_secrets",
    "network_calls", "file_operations", "dangerous_commands",
    "credential_leaks", "external_script_exec",
]

ROOT = Path(__file__).resolve().parent.parent   # works from any folder
MODEL_PATH = ROOT / "models" / "vulnerability_model.pkl"
DATA_PATH = ROOT / "data" / "training" / "train_data.csv"


def train_model(csv_path=DATA_PATH):
    df = pd.read_csv(csv_path)
    X, y = df[FEATURE_COLUMNS], df["label"]

    model = HistGradientBoostingClassifier(
        max_depth=4, learning_rate=0.05, max_iter=200, random_state=42,
        # more findings can never lower the vulnerability probability
        monotonic_cst=[1] * len(FEATURE_COLUMNS),
    )

    # identical feature rows stay in the same fold, so test patterns are unseen
    groups = df.groupby(FEATURE_COLUMNS).ngroup()
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    y_pred = cross_val_predict(model, X, y, groups=groups, cv=folds)
    print(f"Samples: {len(df)} | unique patterns: {groups.nunique()}")
    print("5-fold cross-validation on unseen patterns:")
    print(classification_report(y, y_pred, target_names=["Safe", "Vulnerable"], digits=3))

    model.fit(X, y)
    os.makedirs(MODEL_PATH.parent, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    load_model.cache_clear()
    print(f"Model saved to: {MODEL_PATH}")
    return model


@lru_cache(maxsize=1)
def load_model():
    """Loaded once, then reused for every scanned file."""
    if not MODEL_PATH.exists():
        raise FileNotFoundError("Model not found! Run train_model() first.")
    return joblib.load(MODEL_PATH)


def predict_vulnerability(features):
    kind = features.get("file_type")
    vector = dict.fromkeys(FEATURE_COLUMNS, 0)

    if kind == "python":
        for column in FEATURE_COLUMNS[:5]:
            vector[column] = len(features.get(column, []))
    elif kind == "pipeline":
        vector["dangerous_commands"] = len(
            {item["command"] for item in features.get("dangerous_commands", [])})
        vector["credential_leaks"] = len(features.get("credential_leaks", []))
        vector["external_script_exec"] = len(features.get("external_script_execution", []))
    else:
        return {"error": "Unsupported file type"}

    probability = float(load_model().predict_proba(
        pd.DataFrame([vector])[FEATURE_COLUMNS])[0][1])

    return {
        "filepath": features.get("filepath"),
        "prediction": "VULNERABLE" if probability >= 0.5 else "SAFE",
        "probability": round(probability, 3),
        "feature_vector": vector,
    }
