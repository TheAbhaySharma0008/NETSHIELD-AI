#!/usr/bin/env python3
"""
Dataset validation script for ML subsystem.

Validates the CICIDS dataset structure, checks for missing values,
and generates a validation report.
"""

import sys
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import pandas as pd
import numpy as np
from typing import Dict, Any


def validate_dataset(dataset_path: str) -> Dict[str, Any]:
    """
    Validate dataset structure and quality.
    
    Args:
        dataset_path: Path to dataset CSV
        
    Returns:
        Dict[str, Any]: Validation report
    """
    print(f"Loading dataset from: {dataset_path}")
    
    # Load dataset
    try:
        df = pd.read_csv(dataset_path)
    except Exception as e:
        return {"error": f"Failed to load dataset: {e}"}
    
    report = {
        "filename": os.path.basename(dataset_path),
        "rows": len(df),
        "columns": len(df.columns),
        "column_names": df.columns.tolist()[:20],  # First 20
        "target_column": None,
        "class_distribution": {},
        "missing_values": {},
        "numeric_features": [],
        "categorical_features": [],
        "infinite_values": {},
        "duplicate_rows": 0,
        "issues": [],
    }
    
    # Find target column
    possible_targets = ["Label", "label", "Class", "class"]
    for target in possible_targets:
        if target in df.columns:
            report["target_column"] = target
            break
    
    # Check class distribution
    if report["target_column"]:
        try:
            report["class_distribution"] = df[report["target_column"]].value_counts().to_dict()
        except Exception:
            pass
    
    # Check for missing values
    missing = df.isnull().sum()
    if missing.sum() > 0:
        report["missing_values"] = missing[missing > 0].to_dict()
        report["issues"].append(f"Missing values found in {len(report['missing_values'])} columns")
    
    # Check for infinite values
    for col in df.select_dtypes(include=[np.number]).columns:
        inf_count = np.isinf(df[col]).sum()
        if inf_count > 0:
            report["infinite_values"][col] = int(inf_count)
            report["issues"].append(f"Infinite values found in column: {col}")
    
    # Check for duplicate rows
    report["duplicate_rows"] = df.duplicated().sum()
    if report["duplicate_rows"] > 0:
        report["issues"].append(f"Duplicate rows found: {report['duplicate_rows']}")
    
    # Classify columns
    for col in df.columns:
        if df[col].dtype in ['object', 'category', 'string']:
            report["categorical_features"].append(col)
        elif df[col].dtype in ['int64', 'float64']:
            report["numeric_features"].append(col)
    
    # Generate summary
    print("\n" + "=" * 60)
    print("DATASET VALIDATION REPORT")
    print("=" * 60)
    print(f"File: {report['filename']}")
    print(f"Rows: {report['rows']}")
    print(f"Columns: {report['columns']}")
    print(f"Target column: {report['target_column']}")
    print(f"Duplicate rows: {report['duplicate_rows']}")
    
    if report["class_distribution"]:
        print("\nClass Distribution:")
        for cls, count in report["class_distribution"].items():
            print(f"  {cls}: {count}")
    
    if report["missing_values"]:
        print("\nMissing Values:")
        for col, count in report["missing_values"].items():
            print(f"  {col}: {count}")
    
    if report["issues"]:
        print("\nIssues Found:")
        for issue in report["issues"]:
            print(f"  ⚠ {issue}")
    else:
        print("\n✅ No issues found")
    
    print("=" * 60)
    
    return report


def main():
    """Run dataset validation."""
    dataset_path = os.getenv("DATASET_PATH", "ai/dataset/02-14-2018.csv")
    
    if not os.path.exists(dataset_path):
        print(f"Dataset not found: {dataset_path}")
        print("Set DATASET_PATH environment variable or provide path")
        sys.exit(1)
    
    validate_dataset(dataset_path)


if __name__ == "__main__":
    main()
