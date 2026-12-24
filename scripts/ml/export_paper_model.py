#!/usr/bin/env python3
"""Save the paper's Decision Tree so the running system can use it.

experiments/run_model_comparison.py trains the three classifiers but saves only
their results. This script repeats the paper's exact protocol for the Decision
Tree (Sections 6.1-6.3): same file, Timestamp dropped, inf/NaN -> 0, LabelEncoder,
stratified 80/20 split with seed 42, StandardScaler fitted on the training part
only, DecisionTreeClassifier(max_depth=15, random_state=42).

It then checks the result against experiments/results/model_comparison.json and
refuses to save anything unless accuracy and the confusion matrix match exactly,
so the saved model is the paper's model, not a new one.

Output: ai/models/decision_tree/
  model.pkl         scaler + tree as one scikit-learn Pipeline (takes raw features)
  encoder.pkl       label encoder
  features.json     the 78 input features, in order
  test_indices.npy  row numbers of the 20% test split (never used for training)
  provenance.json   what was checked
"""
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "ai/dataset/02-14-2018.csv"
REF = ROOT / "experiments/results/model_comparison.json"
OUT = ROOT / "ai/models/decision_tree"


def main() -> int:
    df = pd.read_csv(DATA)
    X = df.drop(columns=["Label"]).drop(columns=["Timestamp"])
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    enc = LabelEncoder()
    y = enc.fit_transform(df["Label"])
    idx = np.arange(len(df))
    X_tr, X_te, y_tr, y_te, i_tr, i_te = train_test_split(
        X, y, idx, test_size=0.2, random_state=42, stratify=y)

    model = Pipeline([("scaler", StandardScaler()),
                      ("tree", DecisionTreeClassifier(random_state=42, max_depth=15))])
    model.fit(X_tr, y_tr)
    pred = model.predict(X_te)
    acc = accuracy_score(y_te, pred)
    cm = confusion_matrix(y_te, pred).tolist()

    ref = next(r for r in json.loads(REF.read_text()) if r["model_name"] == "Decision Tree")
    same = abs(acc - ref["accuracy"]) < 1e-12 and cm == ref["confusion_matrix"]
    print(f"accuracy {acc:.10f} (paper {ref['accuracy']:.10f}); confusion matrix matches: {cm == ref['confusion_matrix']}")
    if not same:
        print("Does not reproduce the paper's Decision Tree; nothing saved.")
        return 1

    OUT.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, OUT / "model.pkl")
    joblib.dump(enc, OUT / "encoder.pkl")
    (OUT / "features.json").write_text(json.dumps(
        {"feature_names": list(X.columns), "version": "1.0", "feature_count": X.shape[1]}, indent=2))
    np.save(OUT / "test_indices.npy", i_te)
    (OUT / "provenance.json").write_text(json.dumps({
        "model": "DecisionTreeClassifier(max_depth=15, random_state=42) after StandardScaler",
        "dataset": "ai/dataset/02-14-2018.csv",
        "split": "stratified 80/20, random_state=42",
        "test_rows": int(len(i_te)),
        "accuracy": acc, "confusion_matrix": cm,
        "matches_paper_results": True,
        "classes": list(enc.classes_),
        "scikit_learn": sklearn.__version__,
    }, indent=2))
    print(f"saved to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
