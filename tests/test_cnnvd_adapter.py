"""Tests for CNNVD CVE adapter."""

import csv
import os
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.adapters.cnnvd_adapter import CNNVDAdapter
from src.models.cve import CVERecord


class TestCNNVDAdapter:
    """Test suite for CNNVDAdapter."""

    @pytest.fixture
    def temp_cache_dir(self):
        """Create a temporary directory for cache files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    @pytest.fixture
    def adapter(self, temp_cache_dir):
        """Create CNNVDAdapter instance with temp cache."""
        return CNNVDAdapter(
            api_key=None,
            cache_dir=temp_cache_dir,
            request_delay=0.1,
            timeout=10.0,
        )

    @pytest.fixture
    def sample_cve_records(self):
        """Create sample CVERecord objects."""
        return [
            CVERecord(
                cve_id="CVE-2024-12345",
                cvss_base_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                published_date=datetime.now() - timedelta(days=30),
                affected_component="Microsoft Windows",
                description="Critical vulnerability in Windows kernel",
            ),
            CVERecord(
                cve_id="CVE-2024-67890",
                cvss_base_score=5.5,
                cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                published_date=datetime.now() - timedelta(days=60),
                affected_component="Apache HTTP Server",
                description="Moderate vulnerability in Apache",
            ),
        ]

    def test_initialization(self, adapter, temp_cache_dir):
        """Test adapter initialization."""
        assert adapter.api_key is None
        assert adapter.cache_dir == Path(temp_cache_dir)
        assert adapter.cache_path == Path(temp_cache_dir) / "cnnvd_cache.csv"

    def test_initialization_with_api_key(self, temp_cache_dir):
        """Test adapter initialization with API key."""
        adapter = CNNVDAdapter(
            api_key="test-api-key",
            cache_dir=temp_cache_dir,
        )
        assert adapter.api_key == "test-api-key"

    def test_read_empty_cache(self, adapter):
        """Test reading from empty cache."""
        result = adapter._read_cache()
        assert result == {}

    def test_read_cache_with_records(self, adapter, sample_cve_records, temp_cache_dir):
        """Test reading from cache with existing records."""
        # Write records to cache
        adapter._write_cache(sample_cve_records)

        # Read back
        result = adapter._read_cache()

        assert len(result) == 2
        assert "CVE-2024-12345" in result
        assert "CVE-2024-67890" in result
        assert result["CVE-2024-12345"].cvss_base_score == 9.8
        assert result["CVE-2024-67890"].cvss_base_score == 5.5

    def test_write_cache(self, adapter, sample_cve_records):
        """Test writing records to cache."""
        adapter._write_cache(sample_cve_records)
        assert adapter.cache_path.exists()

    def test_write_cache_preserves_existing(self, adapter, sample_cve_records):
        """Test that writing adds to existing cache."""
        # Write first batch
        adapter._write_cache([sample_cve_records[0]])
        # Write second batch
        adapter._write_cache([sample_cve_records[1]])

        # Should have both records
        cache = adapter._read_cache()
        assert len(cache) == 2

    def test_fetch_cve_empty_list(self, adapter):
        """Test fetching empty CVE list."""
        result = adapter.fetch_cve([])
        assert result == []

    def test_fetch_cve_from_cache(self, adapter, sample_cve_records):
        """Test fetching CVEs that exist in cache."""
        # Pre-populate cache
        adapter._write_cache(sample_cve_records)

        # Fetch (should use cache, no API call)
        result = adapter.fetch_cve(["CVE-2024-12345", "CVE-2024-67890"])

        assert len(result) == 2
        assert result[0].cve_id in ["CVE-2024-12345", "CVE-2024-67890"]

    def test_fetch_cve_no_api_key(self, adapter, temp_cache_dir):
        """Test behavior when no API key is set."""
        # CVE not in cache and no API key
        result = adapter.fetch_cve(["CVE-2024-99999"])
        # Should return empty with warning
        assert result == []

    def test_fetch_cve_api_fallback(self, temp_cache_dir):
        """Test API fallback when CVE not in cache with valid API key."""
        adapter = CNNVDAdapter(
            api_key="test-key",
            cache_dir=temp_cache_dir,
            request_delay=0.1,
        )

        # Mock API response
        mock_response = {
            "code": "200",
            "data": {
                "cnnvdId": "CNNVD-202401-12345",
                "cveId": "CVE-2024-99999",
                "cvssScore": "7.5",
                "severity": "高危",
                "description": "Test vulnerability description",
                "publishedTime": "2024-01-15T10:00:00",
                "vulnerableProduct": "Test Product",
            },
        }

        with patch("httpx.Client") as mock_client_class:
            mock_client = MagicMock()
            mock_client_class.return_value.__enter__.return_value = mock_client
            mock_response_obj = MagicMock()
            mock_response_obj.json.return_value = mock_response
            mock_response_obj.raise_for_status = MagicMock()
            mock_client.post.return_value = mock_response_obj

            result = adapter.fetch_cve(["CVE-2024-99999"])

            assert len(result) == 1
            assert result[0].cve_id == "CVE-2024-99999"
            assert result[0].cvss_base_score == 7.5

    def test_fetch_cve_api_error_fallback(self, temp_cache_dir):
        """Test graceful degradation when API fails."""
        adapter = CNNVDAdapter(
            api_key="test-key",
            cache_dir=temp_cache_dir,
            request_delay=0.1,
        )

        with patch("httpx.Client") as mock_client_class:
            mock_client = MagicMock()
            mock_client_class.return_value.__enter__.return_value = mock_client
            mock_client.post.side_effect = Exception("API Error")

            # Should not raise, returns empty list with warning
            result = adapter.fetch_cve(["CVE-2024-99999"])
            assert result == []

    def test_cache_path_created(self, temp_cache_dir):
        """Test that cache directory is created if not exists."""
        cache_dir = os.path.join(temp_cache_dir, "nested", "cache")
        adapter = CNNVDAdapter(cache_dir=cache_dir)
        assert os.path.exists(cache_dir)

    def test_severity_mapping(self, temp_cache_dir):
        """Test CNNVD severity to standard severity mapping."""
        adapter = CNNVDAdapter(
            api_key="test-key",
            cache_dir=temp_cache_dir,
            request_delay=0.1,
        )

        mock_response = {
            "code": "200",
            "data": {
                "cnnvdId": "CNNVD-202401-12345",
                "cveId": "CVE-2024-99999",
                "cvssScore": "5.0",
                "severity": "中危",
                "description": "Test",
                "publishedTime": "2024-01-15T10:00:00",
                "vulnerableProduct": "Test Product",
            },
        }

        with patch("httpx.Client") as mock_client_class:
            mock_client = MagicMock()
            mock_client_class.return_value.__enter__.return_value = mock_client
            mock_response_obj = MagicMock()
            mock_response_obj.json.return_value = mock_response
            mock_response_obj.raise_for_status = MagicMock()
            mock_client.post.return_value = mock_response_obj

            result = adapter.fetch_cve(["CVE-2024-99999"])

            assert len(result) == 1
            # CVSS 5.0 should map to MEDIUM severity
            assert result[0].severity == "MEDIUM"