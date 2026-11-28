"""
Standalone Inference & Test Prediction Module
Provides high-level prediction utility using the serialized artifacts.
"""
import os
import joblib
import pandas as pd
import numpy as np
from typing import Dict, Any, List, Union


class NIDSPredictor:
    """Loads trained artifacts and executes predictions on raw input dicts or DataFrames."""

    def __init__(self, model_dir: str = "backend/trained_models"):
        self.model_dir = model_dir
        self.model = None
        self.preprocessor = None
        self.feature_names = None
        self.load_artifacts()

    def load_artifacts(self) -> None:
        """Load serialized model, preprocessor, and feature names."""
        model_path = os.path.join(self.model_dir, "intrusion_model.pkl")
        preprocessor_path = os.path.join(self.model_dir, "scaler.pkl")
        features_path = os.path.join(self.model_dir, "feature_names.pkl")

        if not (os.path.exists(model_path) and os.path.exists(preprocessor_path)):
            raise FileNotFoundError(
                f"Trained model artifacts not found in '{self.model_dir}'. Run `python -m backend.ml.train` first."
            )

        self.model = joblib.load(model_path)
        self.preprocessor = joblib.load(preprocessor_path)
        self.feature_names = joblib.load(features_path) if os.path.exists(features_path) else []

    def classify_risk(self, prediction: str, confidence: float, features: Dict[str, Any]) -> str:
        """
        Maps prediction result, confidence, and flow attributes to a risk tier:
        - Normal -> LOW (or MEDIUM if confidence is borderline)
        - Intrusion -> HIGH (or MEDIUM if low confidence)
        """
        if prediction == "Normal":
            return "LOW"
        else:
            if confidence >= 0.85:
                return "HIGH"
            return "MEDIUM"

    def estimate_attack_type(self, features: Dict[str, Any]) -> str:
        """Heuristically estimates specific attack category based on flow signatures."""
        count = float(features.get('count', 0))
        diff_srv = float(features.get('diff_srv_rate', 0))
        src_bytes = float(features.get('src_bytes', 0))
        service = str(features.get('service', '')).lower()
        flag = str(features.get('flag', '')).upper()

        if count >= 100 or flag == 'S0':
            return "DoS / DDoS"
        elif diff_srv >= 0.5 or flag in ['REJ', 'RSTO']:
            return "Port Scan"
        elif service in ['ssh', 'ftp']:
            return "Brute Force"
        elif src_bytes > 2000 or service in ['http', 'https']:
            return "Web Attack"
        return "Generic Intrusion"

    def predict_single(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Predict intrusion status on a single network flow record."""
        df_input = pd.DataFrame([input_data])
        X_trans = self.preprocessor.transform(df_input)

        raw_pred = self.model.predict(X_trans)[0]
        label = "Intrusion" if raw_pred == 1 else "Normal"

        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(X_trans)[0]
            confidence = float(probs[1] if raw_pred == 1 else probs[0])
        else:
            confidence = 1.0

        risk_level = self.classify_risk(label, confidence, input_data)
        attack_type = self.estimate_attack_type(input_data) if label == "Intrusion" else "Normal"

        return {
            "prediction": label,
            "confidence": round(confidence, 4),
            "confidence_percentage": round(confidence * 100, 2),
            "risk_level": risk_level,
            "attack_type": attack_type
        }

    def predict_batch(self, df_input: pd.DataFrame) -> List[Dict[str, Any]]:
        """Predict on batch DataFrame."""
        X_trans = self.preprocessor.transform(df_input)
        raw_preds = self.model.predict(X_trans)
        probs = self.model.predict_proba(X_trans) if hasattr(self.model, "predict_proba") else None

        results = []
        for i, row_dict in enumerate(df_input.to_dict(orient='records')):
            raw_pred = raw_preds[i]
            label = "Intrusion" if raw_pred == 1 else "Normal"
            confidence = float(probs[i][1] if raw_pred == 1 else probs[i][0]) if probs is not None else 1.0
            risk_level = self.classify_risk(label, confidence, row_dict)
            attack_type = self.estimate_attack_type(row_dict) if label == "Intrusion" else "Normal"

            results.append({
                "row_index": i + 1,
                "prediction": label,
                "confidence": round(confidence, 4),
                "confidence_percentage": round(confidence * 100, 2),
                "risk_level": risk_level,
                "attack_type": attack_type,
                **row_dict
            })
        return results


if __name__ == "__main__":
    predictor = NIDSPredictor()
    sample_flow = {
        'duration': 0.01,
        'protocol_type': 'tcp',
        'service': 'http',
        'flag': 'S0',
        'src_bytes': 0,
        'dst_bytes': 0,
        'count': 350,
        'srv_count': 350,
        'same_srv_rate': 1.0,
        'diff_srv_rate': 0.0,
        'dst_host_count': 255,
        'dst_host_srv_count': 255,
        'dst_host_same_srv_rate': 1.0,
        'dst_host_diff_srv_rate': 0.0
    }
    result = predictor.predict_single(sample_flow)
    print("\n--- Sample Test Prediction ---")
    for k, v in result.items():
        print(f"{k}: {v}")
