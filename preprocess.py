"""
ML Preprocessing & Feature Engineering Module
Provides leak-free data cleaning, encoding, and scaling pipelines
compatible with scikit-learn and serializable with Joblib.
"""
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from typing import Tuple, List, Dict, Any, Optional

# Canonical feature list expected by model
CATEGORICAL_FEATURES = ['protocol_type', 'service', 'flag']
NUMERICAL_FEATURES = [
    'duration',
    'src_bytes',
    'dst_bytes',
    'count',
    'srv_count',
    'same_srv_rate',
    'diff_srv_rate',
    'dst_host_count',
    'dst_host_srv_count',
    'dst_host_same_srv_rate',
    'dst_host_diff_srv_rate'
]
ALL_INPUT_FEATURES = CATEGORICAL_FEATURES + NUMERICAL_FEATURES

# Known categorical values (for robust one-hot/label alignment across training & inference)
KNOWN_CATEGORIES = {
    'protocol_type': ['tcp', 'udp', 'icmp'],
    'service': ['http', 'https', 'dns', 'smtp', 'ftp', 'ssh', 'private', 'other'],
    'flag': ['SF', 'S0', 'REJ', 'RSTO', 'SH']
}


class NIDSPreprocessor:
    """
    Modular preprocessor for network intrusion traffic flows.
    Guarantees no data leakage by fitting transformers strictly on training data.
    """

    def __init__(self):
        self.scaler = StandardScaler()
        self.feature_names_: List[str] = []
        self.is_fitted: bool = False

    def _encode_categoricals(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Encode categorical columns into deterministic one-hot binary columns
        aligned with KNOWN_CATEGORIES so inference input always produces identical schema.
        """
        df_encoded = df.copy()
        for col, known_vals in KNOWN_CATEGORIES.items():
            if col in df_encoded.columns:
                # Normalize values to lowercase string
                val_series = df_encoded[col].astype(str).str.lower()
                for val in known_vals:
                    dummy_col_name = f"{col}_{val.lower()}"
                    df_encoded[dummy_col_name] = (val_series == val.lower()).astype(int)
                df_encoded = df_encoded.drop(columns=[col])
        return df_encoded

    def clean_raw_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """Handle missing values, infinite numbers, and column whitespace."""
        df_clean = df.copy()
        # Strip column names
        df_clean.columns = [c.strip() for c in df_clean.columns]

        # Replace inf/-inf with NaN
        df_clean.replace([np.inf, -np.inf], np.nan, inplace=True)

        # Impute missing numericals with 0 or median
        for num_col in NUMERICAL_FEATURES:
            if num_col in df_clean.columns:
                df_clean[num_col] = pd.to_numeric(df_clean[num_col], errors='coerce').fillna(0)

        # Impute missing categoricals with 'other'
        for cat_col in CATEGORICAL_FEATURES:
            if cat_col in df_clean.columns:
                df_clean[cat_col] = df_clean[cat_col].fillna('other').astype(str)

        return df_clean

    def fit(self, X: pd.DataFrame) -> 'NIDSPreprocessor':
        """Fit scaler and establish feature schema from training DataFrame."""
        X_clean = self.clean_raw_data(X)
        X_encoded = self._encode_categoricals(X_clean)

        # Extract only columns that are part of features (exclude label, attack_type, etc.)
        feature_cols = [c for c in X_encoded.columns if c not in ['label', 'attack_type', 'id', 'timestamp']]
        
        # Fit scaler on numerical features only
        num_present = [c for c in NUMERICAL_FEATURES if c in X_clean.columns]
        self.scaler.fit(X_clean[num_present])

        # Record finalized ordered column list
        self.feature_names_ = feature_cols
        self.is_fitted = True
        return self

    def transform(self, X: pd.DataFrame) -> np.ndarray:
        """
        Transform raw input dataframe into standardized numerical numpy array
        matching the exact feature structure fitted during training.
        """
        if not self.is_fitted:
            raise ValueError("NIDSPreprocessor must be fitted before transform can be called.")

        X_clean = self.clean_raw_data(X)
        X_encoded = self._encode_categoricals(X_clean)

        # Ensure all expected feature columns exist in exact order (fill missing with 0)
        for col in self.feature_names_:
            if col not in X_encoded.columns:
                X_encoded[col] = 0

        # Scale numerical columns
        num_present = [c for c in NUMERICAL_FEATURES if c in X_encoded.columns]
        X_encoded[num_present] = self.scaler.transform(X_clean[num_present])

        # Align to the exact ordered feature matrix
        X_final = X_encoded[self.feature_names_]
        return X_final.values

    def fit_transform(self, X: pd.DataFrame) -> np.ndarray:
        """Fit and transform on training data."""
        return self.fit(X).transform(X)


def prepare_training_data(
    csv_path: str,
    test_size: float = 0.20,
    random_seed: int = 42
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, NIDSPreprocessor, List[str], List[str]]:
    """
    Loads dataset, splits into Train and Test sets BEFORE fitting preprocessor
    to prevent data leakage, and returns processed matrices and metadata.
    """
    df = pd.read_csv(csv_path)

    # Separate features and target
    X_raw = df.drop(columns=['label', 'attack_type'], errors='ignore')
    y_binary = (df['label'] == 'Intrusion').astype(int).values  # 0: Normal, 1: Intrusion
    attack_types = df['attack_type'].values if 'attack_type' in df.columns else np.array(['Normal'] * len(df))

    # Split before fitting to guarantee 0 data leakage
    from sklearn.model_selection import train_test_split
    X_train_raw, X_test_raw, y_train, y_test, attack_train, attack_test = train_test_split(
        X_raw, y_binary, attack_types, test_size=test_size, random_state=random_seed, stratify=y_binary
    )

    preprocessor = NIDSPreprocessor()
    X_train = preprocessor.fit_transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    return X_train, X_test, y_train, y_test, preprocessor, list(preprocessor.feature_names_), list(attack_test)
