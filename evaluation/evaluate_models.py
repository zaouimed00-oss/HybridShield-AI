"""Official model-selection experiment of the paper (Tables 4-5, Fig. 6, Supplementary S1).

Trains and evaluates the ten candidate lexical classifiers on ONE fixed
stratified 80/20 split of the repaired corpus, using the project's own
feature extractor (src/lexical/features.py, 16 features of Table 2).

Run from the repository root:
    python -m evaluation.evaluate_models
"""

import time

import numpy as np
import pandas as pd
from sklearn.ensemble import (AdaBoostClassifier, BaggingClassifier,
                              ExtraTreesClassifier,
                              HistGradientBoostingClassifier,
                              RandomForestClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

from src.lexical.features import FEATURE_ORDER, extract_features

DATASET = "data/dataset_repaired.csv"

MODELS = [
    ("RandomForest", RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)),
    ("ExtraTrees", ExtraTreesClassifier(n_estimators=100, random_state=42, n_jobs=-1)),
    ("Bagging", BaggingClassifier(random_state=42, n_jobs=-1)),
    ("KNeighbors", KNeighborsClassifier(n_neighbors=5, algorithm="kd_tree")),
    ("DecisionTree", DecisionTreeClassifier(random_state=42)),
    ("GradientBoosting (histogram-based)", HistGradientBoostingClassifier(random_state=42)),
    ("LinearSVC", make_pipeline(StandardScaler(), LinearSVC(random_state=42))),
    ("LogisticRegression", make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=42))),
    ("AdaBoost", AdaBoostClassifier(random_state=42)),
    ("GaussianNB", GaussianNB()),
]


def main() -> None:
    df = pd.read_csv(DATASET)
    rows = [extract_features(u) for u in df["url"].astype(str)]
    keep = [i for i, r in enumerate(rows) if r is not None]
    X = np.array([[rows[i][c] for c in FEATURE_ORDER] for i in keep], dtype=np.float32)
    y = (df["type"].iloc[keep] == "malicious").astype(int).values
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=42
    )
    print(f"Corpus: {len(y):,} | Train: {len(y_train):,} | Test: {len(y_test):,}\n")

    for name, model in MODELS:
        t0 = time.time()
        model.fit(X_train, y_train)
        pred = model.predict(X_test)
        acc = accuracy_score(y_test, pred)
        print(f"Model: {name}")
        print(f"Accuracy: {acc}")
        print("Classification Report:")
        print(classification_report(y_test, pred, target_names=["legitimate", "malicious"]))
        print(f"Test Accuracy :  {acc:.3f}   ({time.time() - t0:.0f}s)")
        print("-" * 68)


if __name__ == "__main__":
    main()
