"""Train the lexical Random Forest with the exact protocol of the paper.

Dataset : data/dataset_repaired.csv  (columns: url, type)
Split   : stratified 80/20, random_state = 42
Model   : RandomForestClassifier(n_estimators=100, random_state=42)
Output  : models/lexical_model.pkl, models/feature_columns.pkl

Running this script reproduces Table 5 / Fig. 6 of the paper and
Supplementary Material S1.1 exactly.
"""

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from src.lexical.features import FEATURE_ORDER, extract_features

DATASET = "data/dataset_repaired.csv"


def main() -> None:
    df = pd.read_csv(DATASET)
    print(f"Corpus: {len(df):,} URLs")
    print(df["type"].value_counts())

    rows = [extract_features(u) for u in df["url"].astype(str)]
    keep = [i for i, r in enumerate(rows) if r is not None]
    X = np.array([[rows[i][c] for c in FEATURE_ORDER] for i in keep], dtype=np.float32)
    y = (df["type"].iloc[keep] == "malicious").astype(int).values
    print(f"Features extracted for {len(keep):,} URLs ({X.shape[1]} features)")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=42
    )
    print(f"Train: {len(y_train):,}  Test: {len(y_test):,}")

    model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)

    pred = model.predict(X_test)
    print("Model: RandomForest")
    print("Accuracy:", accuracy_score(y_test, pred))
    print("Classification Report:")
    print(classification_report(y_test, pred, target_names=["legitimate", "malicious"]))

    joblib.dump(model, "models/lexical_model.pkl", compress=("xz", 3))  # xz keeps the file < 100 MB (GitHub limit)
    joblib.dump(FEATURE_ORDER, "models/feature_columns.pkl")
    print("Saved: models/lexical_model.pkl, models/feature_columns.pkl")


if __name__ == "__main__":
    main()
