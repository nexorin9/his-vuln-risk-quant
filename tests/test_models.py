"""Unit tests for data models."""

import pytest
from datetime import datetime

from src.models.cve import CVEInput, CVERecord, CVEList
from src.models.asset import AssetInput, AssetRecord, AssetInventory
from src.models.risk import RiskScore, RiskMatrixEntry, PatchPlan


class TestCVEInput:
    """Tests for CVEInput model."""

    def test_valid_cve_id(self):
        """Test valid CVE ID passes validation."""
        cve = CVEInput(cve_id="CVE-2024-12345", cvss_base_score=7.5)
        assert cve.cve_id == "CVE-2024-12345"
        assert cve.cvss_base_score == 7.5

    def test_invalid_cve_id_format(self):
        """Test invalid CVE ID raises ValueError."""
        with pytest.raises(ValueError, match="Invalid CVE ID format"):
            CVEInput(cve_id="CVE-24-12345", cvss_base_score=5.0)

    def test_cvss_score_out_of_range_high(self):
        """Test CVSS score > 10.0 raises ValueError."""
        with pytest.raises(ValueError):
            CVEInput(cve_id="CVE-2024-12345", cvss_base_score=10.5)

    def test_cvss_score_out_of_range_low(self):
        """Test CVSS score < 0 raises ValueError."""
        with pytest.raises(ValueError):
            CVEInput(cve_id="CVE-2024-12345", cvss_base_score=-0.5)

    def test_cvss_score_boundary_values(self):
        """Test CVSS boundary values (0.0 and 10.0)."""
        cve_min = CVEInput(cve_id="CVE-2024-00001", cvss_base_score=0.0)
        cve_max = CVEInput(cve_id="CVE-2024-00002", cvss_base_score=10.0)
        assert cve_min.cvss_base_score == 0.0
        assert cve_max.cvss_base_score == 10.0


class TestAssetInput:
    """Tests for AssetInput model."""

    def test_valid_asset(self):
        """Test valid asset passes validation."""
        asset = AssetInput(
            asset_id="ASSET-001",
            subsystem="HIS门诊",
            business_weight=0.8
        )
        assert asset.asset_id == "ASSET-001"
        assert asset.subsystem == "HIS门诊"
        assert asset.business_weight == 0.8

    def test_empty_subsystem_rejected(self):
        """Test empty subsystem raises ValueError."""
        with pytest.raises(ValueError, match="Subsystem cannot be empty"):
            AssetInput(asset_id="ASSET-002", subsystem="   ", business_weight=0.5)

    def test_business_weight_out_of_range(self):
        """Test business weight outside 0-1 range raises ValueError."""
        with pytest.raises(Exception):  # Pydantic ValidationError
            AssetInput(asset_id="ASSET-003", subsystem="LIS", business_weight=1.5)


class TestCVERecord:
    """Tests for CVERecord model."""

    def test_severity_computed_from_cvss_high(self):
        """Test HIGH severity for CVSS >= 7.0."""
        record = CVERecord(cve_id="CVE-2024-12345", cvss_base_score=8.5)
        assert record.severity == "HIGH"

    def test_severity_computed_from_cvss_medium(self):
        """Test MEDIUM severity for 4.0 <= CVSS < 7.0."""
        record = CVERecord(cve_id="CVE-2024-12346", cvss_base_score=5.5)
        assert record.severity == "MEDIUM"

    def test_severity_computed_from_cvss_low(self):
        """Test LOW severity for CVSS < 4.0."""
        record = CVERecord(cve_id="CVE-2024-12347", cvss_base_score=3.5)
        assert record.severity == "LOW"

    def test_days_since_published_computed(self):
        """Test days_since_published computed from published_date."""
        old_date = datetime(2020, 1, 1)
        record = CVERecord(
            cve_id="CVE-2020-00001",
            cvss_base_score=7.0,
            published_date=old_date
        )
        assert record.days_since_published is not None
        assert record.days_since_published >= 2000  # ~5+ years


class TestAssetInventory:
    """Tests for AssetInventory model."""

    def test_get_subsystems(self):
        """Test getting unique subsystems."""
        inventory = AssetInventory(assets=[
            AssetInput(asset_id="A1", subsystem="HIS门诊", business_weight=0.8),
            AssetInput(asset_id="A2", subsystem="LIS", business_weight=0.9),
            AssetInput(asset_id="A3", subsystem="HIS门诊", business_weight=0.7),
        ])
        subsystems = inventory.get_subsystems()
        assert subsystems == {"HIS门诊", "LIS"}

    def test_len_inventory(self):
        """Test inventory length."""
        inventory = AssetInventory(assets=[
            AssetInput(asset_id="A1", subsystem="HIS", business_weight=0.8),
            AssetInput(asset_id="A2", subsystem="LIS", business_weight=0.9),
        ])
        assert len(inventory) == 2


class TestPatchPlan:
    """Tests for PatchPlan model."""

    def test_is_overdue_true(self):
        """Test overdue detection when past planned date."""
        plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date="2020-01-01",
            status="PLANNED"
        )
        assert plan.is_overdue() is True

    def test_is_overdue_false_when_completed(self):
        """Test overdue returns False for COMPLETED status."""
        plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date="2020-01-01",
            status="COMPLETED"
        )
        assert plan.is_overdue() is False

    def test_is_overdue_false_when_future(self):
        """Test overdue returns False for future planned date."""
        from datetime import timedelta
        future_date = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
        plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date=future_date,
            status="PLANNED"
        )
        assert plan.is_overdue() is False