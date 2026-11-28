"""
ML Model Training & Pipeline Serialization Module
Trains Random Forest, Decision Tree, and Logistic Regression models,
evaluates comparative performance, and serializes the best model into trained_models/.
"""
import os
import sys
import json
import joblib
import numpy as np
from datetime import datetime
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression

from backend.ml.dataset_generator import save_datasets
from backend.ml.preprocess import prepare_training_data
from backend.ml.evaluate import evaluate_model


def run_training_pipeline(
    data_path: str = "data/raw/network_traffic.csv",
    output_dir: str = "backend/trained_models"
) -> None:
    """
    Executes end-to-end training pipeline, evaluates models,
    and serializes the production model and preprocessing objects.
    """
    # 1. Ensure raw dataset exists
    if not os.path.exists(data_path):
        print("[!] Dataset not found. Generating canonical benchmark dataset...", flush=True)
        save_datasets()

    print(f"[*] Loading and preprocessing dataset from {data_path}...", flush=True)
    X_train, X_test, y_train, y_test, preprocessor, feature_names, _ = prepare_training_data(
        csv_path=data_path, test_size=0.20, random_seed=42
    )

    print(f"[+] Dataset Split: {X_train.shape[0]} Training Samples | {X_test.shape[0]} Test Samples", flush=True)
    print(f"[+] Extracted {len(feature_names)} engineered features.", flush=True)

    # 2. Define Model Candidates
    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=12,
            min_samples_split=4,
            random_state=42,
            n_jobs=1
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=10,
            min_samples_split=4,
            random_state=42
        ),
        "Logistic Regression": LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    }

    comparison_results = {}
    best_model_name = None
    best_f1 = -1.0
    best_model_obj = None
    best_metrics = None

    print("\n" + "="*60, flush=True)
    print("      MACHINE LEARNING MODEL EVALUATION & COMPARISON", flush=True)
    print("="*60, flush=True)

    for name, model in models.items():
        print(f"\n[*] Training {name}...", flush=True)
        model.fit(X_train, y_train)

        metrics = evaluate_model(model, X_test, y_test, feature_names)
        comparison_results[name] = metrics

        print(f"    -> Accuracy:  {metrics['accuracy'] * 100:.2f}%", flush=True)
        print(f"    -> Precision: {metrics['precision'] * 100:.2f}%", flush=True)
        print(f"    -> Recall:    {metrics['recall'] * 100:.2f}%", flush=True)
        print(f"    -> F1-Score:  {metrics['f1_score'] * 100:.2f}%", flush=True)

        if metrics['f1_score'] > best_f1:
            best_f1 = metrics['f1_score']
            best_model_name = name
            best_model_obj = model
            best_metrics = metrics

    print("\n" + "="*60, flush=True)
    print(f" SELECTED BEST MODEL: {best_model_name} (F1-Score: {best_f1 * 100:.2f}%)", flush=True)
    print("="*60, flush=True)

    # 3. Save Artifacts to trained_models/
    os.makedirs(output_dir, exist_ok=True)

    # Save trained model
    model_filepath = os.path.join(output_dir, "intrusion_model.pkl")
    joblib.dump(best_model_obj, model_filepath)
    print(f"[+] Serialized Model -> {model_filepath}", flush=True)

    # Save preprocessor
    preprocessor_filepath = os.path.join(output_dir, "scaler.pkl")
    joblib.dump(preprocessor, preprocessor_filepath)
    print(f"[+] Serialized Preprocessor -> {preprocessor_filepath}", flush=True)

    # Save feature names
    features_filepath = os.path.join(output_dir, "feature_names.pkl")
    joblib.dump(feature_names, features_filepath)
    print(f"[+] Serialized Feature Names -> {features_filepath}", flush=True)

    # Save metadata JSON
    metadata = {
        "model_name": best_model_name,
        "algorithm": best_model_obj.__class__.__name__,
        "dataset": "NSL-KDD / CIC-IDS Benchmark Synthetic",
        "training_samples": int(X_train.shape[0]),
        "test_samples": int(X_test.shape[0]),
        "feature_count": len(feature_names),
        "trained_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "best_accuracy": best_metrics["accuracy"],
        "best_f1_score": best_metrics["f1_score"]
    }
    metadata_filepath = os.path.join(output_dir, "model_metadata.json")
    with open(metadata_filepath, "w") as f:
        json.dump(metadata, f, indent=4)
    print(f"[+] Saved Model Metadata -> {metadata_filepath}", flush=True)

    # Save comprehensive evaluation metrics JSON
    metrics_export = {
        "active_model": best_model_name,
        "metrics": best_metrics,
        "comparison": comparison_results
    }
    metrics_filepath = os.path.join(output_dir, "evaluation_metrics.json")
    with open(metrics_filepath, "w") as f:
        json.dump(metrics_export, f, indent=4)
    print(f"[+] Saved Comparative Metrics -> {metrics_filepath}", flush=True)

    print("\n[SUCCESS] Model training and serialization complete!\n", flush=True)


if __name__ == "__main__":
    run_training_pipeline()
