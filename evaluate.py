"""
Model Evaluation & Metrics Module
Computes comprehensive classification metrics:
Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and Feature Importance.
"""
from typing import Dict, Any, List
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


def evaluate_model(
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: List[str]
) -> Dict[str, Any]:
    """
    Evaluates a trained classifier and extracts academic evaluation statistics.
    """
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))

    cm = confusion_matrix(y_test, y_pred).tolist()
    # Format: [[TN, FP], [FN, TP]]
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()

    report_dict = classification_report(
        y_test,
        y_pred,
        target_names=["Normal", "Intrusion"],
        output_dict=True,
        zero_division=0
    )

    # Feature Importance (if tree-based model)
    feature_importance: List[Dict[str, Any]] = []
    if hasattr(model, "feature_importances_"):
        importances = model.feature_importances_
        sorted_indices = np.argsort(importances)[::-1]
        for idx in sorted_indices[:15]:  # Top 15 features
            if idx < len(feature_names):
                feature_importance.append({
                    "feature": feature_names[idx],
                    "importance": round(float(importances[idx]), 4)
                })

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": {
            "matrix": cm,
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "classification_report": report_dict,
        "feature_importance": feature_importance
    }
