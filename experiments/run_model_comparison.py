#!/usr/bin/env python3
"""
Comprehensive ML model comparison for NetShield AI research paper.

This script performs fair comparison of multiple classifiers on the CICIDS2018 dataset
with proper preprocessing, stratified splitting, and comprehensive metrics.
"""

import sys
import os
import json
import time
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, StratifiedKFold, learning_curve
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)
import joblib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

# Set random seed for reproducibility
RANDOM_SEED = 42
np.random.seed(RANDOM_SEED)


def load_and_inspect_dataset(dataset_path):
    """Load dataset and perform initial inspection."""
    print(f"Loading dataset from: {dataset_path}")
    df = pd.read_csv(dataset_path)

    print(f"\nDataset shape: {df.shape}")
    print(f"Columns: {len(df.columns)}")

    # Identify target column
    target_col = None
    for col in ["Label", "label", "Class", "class"]:
        if col in df.columns:
            target_col = col
            break

    if target_col is None:
        raise ValueError("Could not find target column")

    print(f"\nTarget column: {target_col}")

    # Class distribution
    print("\nClass distribution:")
    print(df[target_col].value_counts())
    print(f"\nClass proportions (%):")
    print(df[target_col].value_counts(normalize=True) * 100)

    # Check for missing values
    print(f"\nMissing values per column:")
    missing = df.isnull().sum()
    print(missing[missing > 0])

    # Check for non-finite values
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    non_finite = df[numeric_cols].apply(lambda x: np.isinf(x).sum())
    print(f"\nNon-finite values per column:")
    print(non_finite[non_finite > 0])

    # Check for duplicates
    duplicates = df.duplicated().sum()
    print(f"\nDuplicate rows: {duplicates}")

    return df, target_col


def preprocess_data(df, target_col):
    """Preprocess data with proper train-test split."""
    # Separate features and target
    X = df.drop(columns=[target_col])
    if "Timestamp" in X.columns:
        X = X.drop(columns=["Timestamp"])
    y = df[target_col]

    # Handle non-finite values
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(0)

    # Encode target
    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(y)

    print(f"\nNumber of classes: {len(encoder.classes_)}")
    print(f"Classes: {encoder.classes_}")

    # Stratified train-test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=RANDOM_SEED, stratify=y_encoded
    )

    print(f"\nTraining set: {len(X_train)} samples")
    print(f"Test set: {len(X_test)} samples")

    # Scale features (fit on train only)
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    return X_train_scaled, X_test_scaled, y_train, y_test, encoder, scaler, X.columns.tolist()


def train_and_evaluate_model(model, model_name, X_train, X_test, y_train, y_test, encoder):
    """Train a model and compute comprehensive metrics."""
    print(f"\n{'='*60}")
    print(f"Training {model_name}...")
    print(f"{'='*60}")

    # Train
    start_time = time.time()
    model.fit(X_train, y_train)
    train_time = time.time() - start_time
    print(f"Training time: {train_time:.2f}s")

    # Predict
    start_time = time.time()
    y_pred = model.predict(X_test)
    inference_time = time.time() - start_time
    print(f"Inference time for {len(X_test)} samples: {inference_time:.4f}s")
    print(f"Average inference time per sample: {inference_time/len(X_test)*1000:.4f}ms")

    # Metrics
    accuracy = accuracy_score(y_test, y_pred)
    precision_macro = precision_score(y_test, y_pred, average='macro', zero_division=0)
    recall_macro = recall_score(y_test, y_pred, average='macro', zero_division=0)
    f1_macro = f1_score(y_test, y_pred, average='macro', zero_division=0)
    precision_weighted = precision_score(y_test, y_pred, average='weighted', zero_division=0)
    recall_weighted = recall_score(y_test, y_pred, average='weighted', zero_division=0)
    f1_weighted = f1_score(y_test, y_pred, average='weighted', zero_division=0)

    # Per-class metrics
    class_report = classification_report(
        y_test, y_pred, target_names=encoder.classes_, output_dict=True, zero_division=0
    )

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)

    # False positive rate (for multiclass: FP / (FP + TN) averaged)
    # FPR = FP / (FP + TN) where FP is sum of off-diagonal column entries, TN is sum of off-diagonal row entries
    fpr_per_class = []
    for i in range(len(encoder.classes_)):
        fp = cm[:, i].sum() - cm[i, i]
        tn = cm.sum() - cm[:, i].sum() - cm[i, :].sum() + cm[i, i]
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        fpr_per_class.append(fpr)
    fpr_macro = np.mean(fpr_per_class)

    print(f"\nAccuracy: {accuracy:.4f}")
    print(f"Macro Precision: {precision_macro:.4f}")
    print(f"Macro Recall: {recall_macro:.4f}")
    print(f"Macro F1: {f1_macro:.4f}")
    print(f"Weighted F1: {f1_weighted:.4f}")
    print(f"Macro FPR: {fpr_macro:.4f}")

    results = {
        "model_name": model_name,
        "accuracy": accuracy,
        "precision_macro": precision_macro,
        "recall_macro": recall_macro,
        "f1_macro": f1_macro,
        "precision_weighted": precision_weighted,
        "recall_weighted": recall_weighted,
        "f1_weighted": f1_weighted,
        "fpr_macro": fpr_macro,
        "inference_time_ms": inference_time / len(X_test) * 1000,
        "train_time_s": train_time,
        "confusion_matrix": cm.tolist(),
        "classification_report": class_report,
        "fpr_per_class": fpr_per_class,
    }

    return results


def plot_learning_curve(model, model_name, X_train, y_train, output_dir):
    """Generate learning curve for the model."""
    print(f"\nGenerating learning curve for {model_name}...")

    train_sizes, train_scores, val_scores = learning_curve(
        model,
        X_train,
        y_train,
        cv=5,
        n_jobs=-1,
        train_sizes=np.linspace(0.1, 1.0, 10),
        scoring='f1_weighted',
        random_state=RANDOM_SEED,
    )

    train_mean = np.mean(train_scores, axis=1)
    train_std = np.std(train_scores, axis=1)
    val_mean = np.mean(val_scores, axis=1)
    val_std = np.std(val_scores, axis=1)

    plt.figure(figsize=(10, 6))
    plt.plot(train_sizes, train_mean, 'o-', color='blue', label='Training F1')
    plt.fill_between(train_sizes, train_mean - train_std, train_mean + train_std, alpha=0.1, color='blue')
    plt.plot(train_sizes, val_mean, 'o-', color='red', label='Cross-validation F1')
    plt.fill_between(train_sizes, val_mean - val_std, val_mean + val_std, alpha=0.1, color='red')
    plt.xlabel('Training Set Size')
    plt.ylabel('Weighted F1 Score')
    plt.title(f'Learning Curve: {model_name}')
    plt.legend(loc='best')
    plt.grid(True, alpha=0.3)
    plt.tight_layout()

    output_path = os.path.join(output_dir, f"learning_curve_{model_name.replace(' ', '_').lower()}.png")
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    plt.close()
    print(f"Learning curve saved to: {output_path}")

    return {
        "train_sizes": train_sizes.tolist(),
        "train_scores_mean": train_mean.tolist(),
        "train_scores_std": train_std.tolist(),
        "val_scores_mean": val_mean.tolist(),
        "val_scores_std": val_std.tolist(),
    }


def plot_confusion_matrix(cm, class_names, model_name, output_dir):
    """Plot confusion matrix heatmap."""
    cm_array = np.array(cm)
    plt.figure(figsize=(12, 10))
    plt.imshow(cm_array, interpolation='nearest', cmap=plt.cm.Blues)
    plt.title(f'Confusion Matrix: {model_name}')
    plt.colorbar(label='Count')

    # Add text annotations
    thresh = cm_array.max() / 2
    for i in range(len(class_names)):
        for j in range(len(class_names)):
            plt.text(j, i, format(cm_array[i, j], 'd'),
                    horizontalalignment="center",
                    color="white" if cm_array[i, j] > thresh else "black")

    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    plt.xticks(range(len(class_names)), class_names, rotation=45, ha='right')
    plt.yticks(range(len(class_names)), class_names)
    plt.tight_layout()

    output_path = os.path.join(output_dir, f"confusion_matrix_{model_name.replace(' ', '_').lower()}.png")
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    plt.close()
    print(f"Confusion matrix saved to: {output_path}")


def plot_model_comparison(results, output_dir):
    """Plot model comparison bar chart."""
    models = [r["model_name"] for r in results]
    accuracies = [r["accuracy"] * 100 for r in results]

    plt.figure(figsize=(10, 6))
    bars = plt.bar(models, accuracies, color=['#1f77b4', '#ff7f0e', '#2ca02c'])
    plt.xlabel('Model')
    plt.ylabel('Accuracy (%)')
    plt.title('Model Comparison: Test Accuracy')
    plt.ylim(0, 100)
    plt.grid(True, alpha=0.3, axis='y')

    # Add value labels on bars
    for bar, acc in zip(bars, accuracies):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5,
                f'{acc:.2f}%', ha='center', va='bottom', fontweight='bold')

    plt.tight_layout()

    output_path = os.path.join(output_dir, "model_comparison.png")
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    plt.close()
    print(f"Model comparison chart saved to: {output_path}")


def main():
    """Run the complete model comparison experiment."""
    print("="*80)
    print("NETSHIELD AI - ML MODEL COMPARISON EXPERIMENT")
    print("="*80)
    print(f"Started at: {datetime.now().isoformat()}")
    print(f"Random seed: {RANDOM_SEED}")

    # Paths
    dataset_path = os.getenv("DATASET_PATH", "ai/dataset/02-14-2018.csv")
    results_dir = os.getenv("RESULTS_DIR", "experiments/results")
    figures_dir = os.path.join(results_dir, "confusion_matrices")

    os.makedirs(results_dir, exist_ok=True)
    os.makedirs(figures_dir, exist_ok=True)

    # Load and inspect dataset
    df, target_col = load_and_inspect_dataset(dataset_path)

    # Preprocess
    X_train, X_test, y_train, y_test, encoder, scaler, feature_names = preprocess_data(df, target_col)

    # Define models
    models = [
        ("Logistic Regression", LogisticRegression(max_iter=1000, random_state=RANDOM_SEED, n_jobs=-1)),
        ("Decision Tree", DecisionTreeClassifier(random_state=RANDOM_SEED, max_depth=15)),
        ("Random Forest", RandomForestClassifier(n_estimators=100, max_depth=15, random_state=RANDOM_SEED, n_jobs=-1)),
    ]

    # Train and evaluate all models
    all_results = []
    learning_curves = {}

    for model_name, model in models:
        results = train_and_evaluate_model(model, model_name, X_train, X_test, y_train, y_test, encoder)
        all_results.append(results)

        # Plot confusion matrix
        plot_confusion_matrix(
            results["confusion_matrix"],
            encoder.classes_,
            model_name,
            figures_dir
        )

        # Generate learning curve (for Random Forest only as representative)
        if model_name == "Random Forest":
            lc_data = plot_learning_curve(model, model_name, X_train, y_train, results_dir)
            learning_curves[model_name] = lc_data

    # Plot model comparison
    plot_model_comparison(all_results, results_dir)

    # Save results
    # CSV format
    csv_path = os.path.join(results_dir, "model_comparison.csv")
    csv_data = []
    for r in all_results:
        csv_data.append({
            "Model": r["model_name"],
            "Accuracy (%)": r["accuracy"] * 100,
            "Precision (%)": r["precision_weighted"] * 100,
            "Recall (%)": r["recall_weighted"] * 100,
            "Macro F1 (%)": r["f1_macro"] * 100,
            "Weighted F1 (%)": r["f1_weighted"] * 100,
            "Inference Time (ms)": r["inference_time_ms"],
        })
    pd.DataFrame(csv_data).to_csv(csv_path, index=False)
    print(f"\nCSV results saved to: {csv_path}")

    # JSON format
    json_path = os.path.join(results_dir, "model_comparison.json")
    with open(json_path, 'w') as f:
        json.dump(all_results, f, indent=2)
    print(f"JSON results saved to: {json_path}")

    # Classification reports
    cr_path = os.path.join(results_dir, "classification_reports.json")
    with open(cr_path, 'w') as f:
        json.dump({r["model_name"]: r["classification_report"] for r in all_results}, f, indent=2)
    print(f"Classification reports saved to: {cr_path}")

    # Experiment config
    config = {
        "dataset_path": dataset_path,
        "dataset_shape": df.shape,
        "target_column": target_col,
        "num_classes": len(encoder.classes_),
        "classes": encoder.classes_.tolist(),
        "num_features": len(feature_names),
        "train_size": len(X_train),
        "test_size": len(X_test),
        "random_seed": RANDOM_SEED,
        "models_trained": [r["model_name"] for r in all_results],
        "timestamp": datetime.now().isoformat(),
    }
    config_path = os.path.join(results_dir, "experiment_config.json")
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2)
    print(f"Experiment config saved to: {config_path}")

    # Learning curves data
    if learning_curves:
        lc_path = os.path.join(results_dir, "learning_curves.json")
        with open(lc_path, 'w') as f:
            json.dump(learning_curves, f, indent=2)
        print(f"Learning curves saved to: {lc_path}")

    print("\n" + "="*80)
    print("EXPERIMENT COMPLETED")
    print("="*80)
    print(f"Results directory: {results_dir}")
    print(f"Ended at: {datetime.now().isoformat()}")

    # Print summary table
    print("\n" + "="*80)
    print("SUMMARY TABLE")
    print("="*80)
    print(f"{'Model':<20} {'Accuracy (%)':<15} {'Macro F1 (%)':<15} {'Weighted F1 (%)':<15}")
    print("-"*80)
    for r in all_results:
        print(f"{r['model_name']:<20} {r['accuracy']*100:<15.2f} {r['f1_macro']*100:<15.2f} {r['f1_weighted']*100:<15.2f}")


if __name__ == "__main__":
    main()
