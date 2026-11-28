"""
Unit Tests for Model Prediction Service & Risk Classification
"""
import pytest
from backend.services.prediction_service import PredictionService


def test_predict_normal_flow():
    """Verify standard web traffic flow is predicted as Normal with LOW risk."""
    normal_flow = {
        'duration': 0.15,
        'protocol_type': 'tcp',
        'service': 'http',
        'flag': 'SF',
        'src_bytes': 450,
        'dst_bytes': 3500,
        'count': 3,
        'srv_count': 3,
        'same_srv_rate': 1.0,
        'diff_srv_rate': 0.0,
        'dst_host_count': 40,
        'dst_host_srv_count': 36,
        'dst_host_same_srv_rate': 0.90,
        'dst_host_diff_srv_rate': 0.10,
    }
    result = PredictionService.predict_single(normal_flow, save_to_db=False)

    assert result['prediction'] == 'Normal'
    assert result['risk_level'] == 'LOW'
    assert result['confidence'] > 0.50
    assert result['attack_type'] == 'Normal'


def test_predict_dos_attack_flow():
    """Verify high-volume SYN flood flow is predicted as Intrusion with HIGH risk."""
    dos_flow = {
        'duration': 0.001,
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
        'dst_host_diff_srv_rate': 0.0,
    }
    result = PredictionService.predict_single(dos_flow, save_to_db=False)

    assert result['prediction'] == 'Intrusion'
    assert result['risk_level'] in ['HIGH', 'MEDIUM']
    assert result['confidence'] > 0.50
    assert 'DoS' in result['attack_type']
