#!/usr/bin/env python3
"""
Model training script for ML subsystem.

Trains a model using the CICIDS dataset with proper evaluation.
"""

import sys
import os
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, confusion_matrix
import joblib


def train_model(dataset_path: str, output_dir: str):
    """
    Train ML model on dataset.
    
    Args:
        dataset_path: Path to dataset CSV
        output_dir: Output directory for artifacts
    """
    print(f"Loading dataset from: {dataset_path}")
    df = pd.read_csv(dataset_path)
    
    # Identify target column
    target_col = None
    for col in ["Label", "label", "Class", "class"]:
        if col in df.columns:
            target_col = col
            break
    
    if target_col is None:
        print("Could not find target column")
        return
    
    # Separate features and target
    X = df.drop(columns=[target_col])
    if "Timestamp" in X.columns:
        X = X.drop(columns=["Timestamp"])
    y = df[target_col]
    
    # Handle missing values
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(0)
    
    # Encode target
    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(y)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42
    )
    
    print(f"Training set: {len(X_train)} samples")
    print(f"Test set: {len(X_test)} samples")
    
    # Train model
    print("Training RandomForestClassifier...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=encoder.classes_))
    
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    # Save artifacts
    os.makedirs(output_dir, exist_ok=True)
    
    model_path = os.path.join(output_dir, "model.pkl")
    encoder_path = os.path.join(output_dir, "encoder.pkl")
    schema_path = os.path.join(output_dir, "features.json")
    
    joblib.dump(model, model_path)
    joblib.dump(encoder, encoder_path)
    
    # Save feature schema
    feature_schema = {
        "feature_names": X.columns.tolist(),
        "version": "1.0",
        "feature_count": len(X.columns),
    }
    with open(schema_path, 'w') as f:
        json.dump(feature_schema, f, indent=2)
    
    print(f"\nArtifacts saved to: {output_dir}")
    print(f"  - Model: {model_path}")
    print(f"  - Encoder: {encoder_path}")
    print(f"  - Schema: {schema_path}")


def main():
    """Run training."""
    dataset_path = os.getenv("DATASET_PATH", "ai/dataset/02-14-2018.csv")
    output_dir = os.getenv("ML_MODEL_DIR", "ai/models")
    
    if not os.path.exists(dataset_path):
        print(f"Dataset not found: {dataset_path}")
        sys.exit(1)
    
    train_model(dataset_path, output_dir)


if __name__ == "__main__":
    main()
