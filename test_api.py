"""
Integration Tests for Flask REST API and HTML View Routes
"""
import pytest
import io
from backend.app import create_app


@pytest.fixture
def client():
    """Create Flask test client."""
    app = create_app()
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client


def test_health_api(client):
    """Verify /api/health endpoint."""
    res = client.get('/api/health')
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data['success'] is True
    assert json_data['data']['status'] == 'healthy'


def test_predict_api_valid(client):
    """Verify /api/predict with valid payload."""
    payload = {
        'duration': 0.1,
        'protocol_type': 'tcp',
        'service': 'http',
        'flag': 'SF',
        'src_bytes': 500,
        'dst_bytes': 3500,
        'count': 5,
        'srv_count': 5,
        'same_srv_rate': 1.0,
        'diff_srv_rate': 0.0,
        'dst_host_count': 50,
        'dst_host_srv_count': 45,
        'dst_host_same_srv_rate': 0.9,
        'dst_host_diff_srv_rate': 0.1,
    }
    res = client.post('/api/predict', json=payload)
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data['success'] is True
    assert 'prediction' in json_data['data']
    assert 'confidence' in json_data['data']


def test_predict_api_missing_fields(client):
    """Verify /api/predict returns 422 when required fields are missing."""
    incomplete_payload = {'duration': 0.1, 'protocol_type': 'tcp'}
    res = client.post('/api/predict', json=incomplete_payload)
    assert res.status_code == 422
    json_data = res.get_json()
    assert json_data['success'] is False


def test_dashboard_stats_api(client):
    """Verify /api/dashboard/stats endpoint."""
    res = client.get('/api/dashboard/stats')
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data['success'] is True
    assert 'statistics' in json_data['data']


def test_history_api(client):
    """Verify /api/history endpoint."""
    res = client.get('/api/history')
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data['success'] is True
    assert 'records' in json_data['data']


def test_html_views(client):
    """Verify all front-end HTML routes render with status 200."""
    views = ['/', '/prediction', '/upload', '/history', '/about']
    for view in views:
        res = client.get(view)
        assert res.status_code == 200
        assert b"NIDS" in res.data
