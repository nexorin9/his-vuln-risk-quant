"""Tests for API health endpoints."""
import sys
from pathlib import Path

# Add project root to path for his_vuln_risk_quant imports
PROJECT_ROOT = Path(__file__).parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from fastapi.testclient import TestClient

from his_vuln_risk_quant.src.main import app


@pytest.fixture
def client():
    return TestClient(app)


def test_health_returns_ok(client):
    """GET /health returns status ok."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"


def test_health_response_model(client):
    """GET /health response matches HealthResponse schema."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert set(data.keys()) == {"status"}


def test_ready_endpoint_exists(client):
    """GET /ready returns a response (possibly degraded before task 23)."""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert data["status"] in ("ready", "degraded")


def test_ready_has_required_fields(client):
    """GET /ready response has all required fields."""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "config_file" in data
    assert "data_dir" in data
    assert "database" in data
    assert "details" in data


def test_ready_config_file_check(client):
    """GET /ready checks config.yaml existence."""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["config_file"] is True


def test_ready_data_dir_check(client):
    """GET /ready checks data directory."""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["data_dir"] is True


def test_ready_database_field_present(client):
    """GET /ready includes database field (may be False before task 23)."""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert "database" in data
    assert isinstance(data["database"], bool)


def test_ready_details_has_component_status(client):
    """GET /ready details contains per-component status."""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert "details" in data
    details = data["details"]
    assert "config_file" in details
    assert "data_dir" in details
    assert "database" in details


def test_cors_headers(client):
    """CORS headers are present when Origin is provided."""
    response = client.get("/health", headers={"Origin": "http://localhost"})
    assert "access-control-allow-origin" in response.headers


def test_exception_handler_returns_json(client):
    """JSON accept header returns JSON content type."""
    response = client.get("/health", headers={"accept": "application/json"})
    assert response.status_code == 200
    assert response.headers.get("content-type", "").startswith("application/json")
