"""
Unit Tests for ML Preprocessing Pipeline
"""
import pytest
import pandas as pd
import numpy as np
from backend.ml.preprocess import NIDSPreprocessor, ALL_INPUT_FEATURES


def test_preprocessor_fit_transform():
    """Verify preprocessor fits and transforms sample DataFrame without errors."""
    data = {
        'duration': [0.1, 1.2, 0.05],
        'protocol_type': ['tcp', 'udp', 'icmp'],
        'service': ['http', 'dns', 'ssh'],
        'flag': ['SF', 'S0', 'REJ'],
        'src_bytes': [500, 120, 0],
        'dst_bytes': [4000, 300, 0],
        'count': [5, 2, 150],
        'srv_count': [5, 2, 150],
        'same_srv_rate': [1.0, 1.0, 1.0],
        'diff_srv_rate': [0.0, 0.0, 0.0],
        'dst_host_count': [50, 20, 255],
        'dst_host_srv_count': [45, 18, 255],
        'dst_host_same_srv_rate': [0.9, 0.9, 1.0],
        'dst_host_diff_srv_rate': [0.1, 0.1, 0.0],
    }
    df = pd.DataFrame(data)

    preprocessor = NIDSPreprocessor()
    X_trans = preprocessor.fit_transform(df)

    assert X_trans.shape[0] == 3
    assert X_trans.shape[1] == len(preprocessor.feature_names_)
    assert not np.isnan(X_trans).any()


def test_preprocessor_missing_value_handling():
    """Verify missing and infinite values are cleaned gracefully."""
    data = {
        'duration': [np.nan, 1.0],
        'protocol_type': ['tcp', None],
        'service': [None, 'http'],
        'flag': ['SF', np.nan],
        'src_bytes': [np.inf, 200],
        'dst_bytes': [100, -np.inf],
        'count': [1, 2],
        'srv_count': [1, 2],
        'same_srv_rate': [1.0, 1.0],
        'diff_srv_rate': [0.0, 0.0],
        'dst_host_count': [10, 10],
        'dst_host_srv_count': [10, 10],
        'dst_host_same_srv_rate': [1.0, 1.0],
        'dst_host_diff_srv_rate': [0.0, 0.0],
    }
    df = pd.DataFrame(data)
    preprocessor = NIDSPreprocessor()
    X_trans = preprocessor.fit_transform(df)

    assert not np.isnan(X_trans).any()
    assert not np.isinf(X_trans).any()
