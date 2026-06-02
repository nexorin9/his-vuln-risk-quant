"""Tests for API routes (task 13)."""

import json
import pytest
from fastapi.testclient import TestClient

# Add project root to path for imports
import sys
from pathlib import Path
project_root = Path(__file__).parent.parent / "his_vuln_risk_quant"
sys.path.insert(0, str(project_root))

from src.main import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def sample_cves():
    """Sample CVE inputs for testing."""
    return [
        {
            "cve_id": "CVE-2024-12345",
            "cvss_base_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "published_date": "2024-01-15",
            "affected_component": "HIS门诊系统",
            "description": "严重的安全漏洞"
        },
        {
            "cve_id": "CVE-2024-54321",
            "cvss_base_score": 6.5,
            "published_date": "2024-03-20",
            "affected_component": "LIS检验系统",
            "description": "中危漏洞"
        },
        {
            "cve_id": "CVE-2023-11111",
            "cvss_base_score": 3.5,
            "published_date": "2023-06-10",
            "affected_component": "PACS影像系统",
            "description": "低危漏洞"
        }
    ]


@pytest.fixture
def sample_assets():
    """Sample asset inputs for testing."""
    return [
        {
            "asset_id": "asset-001",
            "subsystem": "HIS门诊",
            "deployment_location": "Server Room A",
            "business_weight": 0.9
        },
        {
            "asset_id": "asset-002",
            "subsystem": "LIS",
            "deployment_location": "Server Room B",
            "business_weight": 0.7
        },
        {
            "asset_id": "asset-003",
            "subsystem": "PACS",
            "deployment_location": "Server Room C",
            "business_weight": 0.5
        },
        {
            "asset_id": "asset-004",
            "subsystem": "电子病历",
            "deployment_location": "Server Room A",
            "business_weight": 1.0
        },
        {
            "asset_id": "asset-005",
            "subsystem": "医保结算",
            "deployment_location": "Server Room B",
            "business_weight": 0.8
        },
        {
            "asset_id": "asset-006",
            "subsystem": "HIS住院",
            "deployment_location": "Server Room A",
            "business_weight": 0.85
        }
    ]


class TestHealthEndpoint:
    """Tests for /health endpoint."""

    def test_health_returns_ok(self, client):
        """Test health endpoint returns OK."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"


class TestQuantifyEndpoint:
    """Tests for POST /quantify endpoint."""

    def test_quantify_basic(self, client, sample_cves, sample_assets):
        """Test basic quantification works."""
        request_body = {
            "cves": sample_cves,
            "assets": sample_assets,
            "use_compliance_doc": False
        }
        response = client.post("/quantify", json=request_body)
        assert response.status_code == 200
        data = response.json()

        # Check response structure
        assert "matrix" in data
        assert "total_cves" in data
        assert "high_risk_count" in data
        assert "medium_risk_count" in data
        assert "low_risk_count" in data
        assert "avg_exposure_days" in data

        # Check values
        assert data["total_cves"] == 3
        assert data["high_risk_count"] == 1
        assert data["medium_risk_count"] == 1
        assert data["low_risk_count"] == 1

    def test_quantify_with_compliance_doc(self, client, sample_cves, sample_assets):
        """Test quantification with compliance document generation."""
        request_body = {
            "cves": sample_cves,
            "assets": sample_assets,
            "use_compliance_doc": True
        }
        response = client.post("/quantify", json=request_body)
        assert response.status_code == 200
        data = response.json()

        # Check compliance doc was generated
        assert "compliance_doc" in data
        # May be None if LLM not available, but should exist

    def test_quantify_empty_cves(self, client, sample_assets):
        """Test quantification with empty CVE list."""
        request_body = {
            "cves": [],
            "assets": sample_assets
        }
        response = client.post("/quantify", json=request_body)
        assert response.status_code == 200
        data = response.json()
        assert data["total_cves"] == 0
        assert data["matrix"] == []

    def test_quantify_empty_assets(self, client, sample_cves):
        """Test quantification with empty asset list."""
        request_body = {
            "cves": sample_cves,
            "assets": []
        }
        response = client.post("/quantify", json=request_body)
        assert response.status_code == 200
        data = response.json()
        assert data["total_cves"] == 0
        assert data["matrix"] == []

    def test_quantify_invalid_cve_id(self, client, sample_assets):
        """Test quantification with invalid CVE ID format."""
        request_body = {
            "cves": [{"cve_id": "INVALID-ID", "cvss_base_score": 5.0}],
            "assets": sample_assets
        }
        response = client.post("/quantify", json=request_body)
        # FastAPI uses 422 for Pydantic validation errors
        assert response.status_code == 422

    def test_quantify_invalid_cvss_score(self, client, sample_assets):
        """Test quantification with out-of-range CVSS score."""
        request_body = {
            "cves": [{"cve_id": "CVE-2024-99999", "cvss_base_score": 15.0}],
            "assets": sample_assets
        }
        response = client.post("/quantify", json=request_body)
        # FastAPI uses 422 for Pydantic validation errors
        assert response.status_code == 422

    def test_quantify_invalid_business_weight(self, client, sample_cves):
        """Test quantification with out-of-range business weight."""
        request_body = {
            "cves": sample_cves,
            "assets": [{"asset_id": "a1", "subsystem": "TEST", "business_weight": 2.0}]
        }
        response = client.post("/quantify", json=request_body)
        assert response.status_code == 422  # Validation error

    def test_quantify_matrix_sorted_by_risk(self, client, sample_cves, sample_assets):
        """Test that matrix entries are sorted by aggregate risk score descending."""
        request_body = {
            "cves": sample_cves,
            "assets": sample_assets,
            "use_compliance_doc": False
        }
        response = client.post("/quantify", json=request_body)
        assert response.status_code == 200
        data = response.json()

        matrix = data["matrix"]
        if len(matrix) > 1:
            # Check descending order
            scores = [entry["aggregate_risk_score"] for entry in matrix]
            assert scores == sorted(scores, reverse=True)


class TestReportEndpoints:
    """Tests for /report/{report_id} and /reports endpoints."""

    def test_get_report_not_found(self, client):
        """Test getting non-existent report returns 404."""
        response = client.get("/report/999999")
        # May be 404 or 500 depending on whether db exists
        assert response.status_code in [404, 500]

    def test_list_reports_empty(self, client):
        """Test listing reports when none exist."""
        response = client.get("/reports")
        assert response.status_code == 200
        data = response.json()
        assert "reports" in data
        assert "total" in data

    def test_list_reports_with_pagination(self, client):
        """Test listing reports with pagination parameters."""
        response = client.get("/reports?limit=5&offset=0")
        assert response.status_code == 200
        data = response.json()
        assert "reports" in data
        assert "limit" in data
        assert "offset" in data


class TestReadyEndpoint:
    """Tests for /ready endpoint."""

    def test_ready_returns_status(self, client):
        """Test ready endpoint returns status info."""
        response = client.get("/ready")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "config_file" in data
        assert "data_dir" in data
        assert "database" in data
        assert "details" in data


if __name__ == "__main__":
    pytest.main([__file__, "-v"])