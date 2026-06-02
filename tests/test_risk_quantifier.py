"""Unit tests for risk quantifier engine."""

import pytest
from datetime import datetime, timedelta

from src.engine.risk_quantifier import RiskQuantifier
from src.models.cve import CVEInput, CVEList
from src.models.asset import AssetInput, AssetInventory
from src.models.risk import RiskMatrixEntry


class TestRiskQuantifier:
    """Tests for RiskQuantifier class."""

    @pytest.fixture
    def quantifier(self):
        """Create a RiskQuantifier instance."""
        return RiskQuantifier()

    @pytest.fixture
    def sample_cves(self):
        """Create sample CVE list."""
        return CVEList(cves=[
            CVEInput(
                cve_id="CVE-2024-00001",
                cvss_base_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                published_date="2024-01-01T00:00:00Z",
                affected_component="OpenSSH",
                description="Remote code execution vulnerability"
            ),
            CVEInput(
                cve_id="CVE-2024-00002",
                cvss_base_score=5.5,
                published_date="2024-06-01T00:00:00Z",
                affected_component="MySQL",
                description="SQL injection vulnerability"
            ),
            CVEInput(
                cve_id="CVE-2024-00003",
                cvss_base_score=3.0,
                published_date="2024-03-01T00:00:00Z",
                affected_component="Tomcat",
                description="Information disclosure vulnerability"
            ),
        ])

    @pytest.fixture
    def sample_assets(self):
        """Create sample asset inventory."""
        return AssetInventory(assets=[
            AssetInput(
                asset_id="ASSET-001",
                subsystem="HIS门诊",
                business_weight=0.9
            ),
            AssetInput(
                asset_id="ASSET-002",
                subsystem="HIS住院",
                business_weight=1.0
            ),
            AssetInput(
                asset_id="ASSET-003",
                subsystem="LIS",
                business_weight=0.7
            ),
        ])

    def test_exposure_coefficient_formula(self, quantifier):
        """Test exposure coefficient computation."""
        # Day 0 -> coefficient 1.0
        assert quantifier._compute_exposure_coefficient(0) == 1.0

        # Day 1 -> 1 + log(2)/10 ≈ 1.03
        coeff_1 = quantifier._compute_exposure_coefficient(1)
        assert coeff_1 > 1.0
        assert coeff_1 < 1.1

        # Day 100 -> 1 + log(101)/10 ≈ 1.2
        coeff_100 = quantifier._compute_exposure_coefficient(100)
        assert coeff_100 > 1.15

    def test_risk_score_computation(self, quantifier):
        """Test raw risk score formula: CVSS × weight × exposure_coeff."""
        score = quantifier._compute_risk_score(
            cvss_base_score=8.0,
            business_weight=0.8,
            days_since_published=0
        )
        # With exposure_coeff = 1.0, risk = 8.0 * 0.8 * 1.0 = 6.4
        assert score == 6.4

    def test_risk_level_boundaries(self, quantifier):
        """Test risk level determination."""
        assert quantifier._determine_risk_level(7.0) == "HIGH"
        assert quantifier._determine_risk_level(6.9) == "MEDIUM"
        assert quantifier._determine_risk_level(4.0) == "MEDIUM"
        assert quantifier._determine_risk_level(3.9) == "LOW"

    def test_patch_urgency_immediate(self, quantifier):
        """Test IMMEDIATE urgency for critical cases."""
        urgency = quantifier._determine_patch_urgency(
            cvss_score=9.5, risk_level="HIGH", days_since_published=100
        )
        assert urgency == "IMMEDIATE"

        urgency2 = quantifier._determine_patch_urgency(
            cvss_score=7.0, risk_level="HIGH", days_since_published=400
        )
        assert urgency2 == "IMMEDIATE"

    def test_patch_urgency_within_week(self, quantifier):
        """Test WITHIN_WEEK urgency."""
        urgency = quantifier._determine_patch_urgency(
            cvss_score=7.5, risk_level="HIGH", days_since_published=30
        )
        assert urgency == "WITHIN_WEEK"

    def test_patch_urgency_within_month(self, quantifier):
        """Test WITHIN_MONTH urgency for MEDIUM risk."""
        urgency = quantifier._determine_patch_urgency(
            cvss_score=5.0, risk_level="MEDIUM", days_since_published=30
        )
        assert urgency == "WITHIN_MONTH"

    def test_patch_urgency_acceptable(self, quantifier):
        """Test ACCEPTABLE urgency for LOW risk."""
        urgency = quantifier._determine_patch_urgency(
            cvss_score=3.0, risk_level="LOW", days_since_published=30
        )
        assert urgency == "ACCEPTABLE"

    def test_calculate_risk_matrix(self, quantifier, sample_cves, sample_assets):
        """Test full risk matrix calculation."""
        matrix = quantifier.calculate_risk_matrix(sample_cves, sample_assets)

        assert len(matrix) == 3  # 3 CVEs

        # First entry should be highest risk (CVE-2024-00001 with highest CVSS)
        assert matrix[0].cve_id == "CVE-2024-00001"
        assert matrix[0].aggregate_risk_score > matrix[1].aggregate_risk_score

        # Priority ranks should be 1, 2, 3
        assert matrix[0].priority_rank == 1
        assert matrix[2].priority_rank == 3

    def test_matrix_sorted_by_risk_score(self, quantifier, sample_cves, sample_assets):
        """Test matrix is sorted by aggregate_risk_score descending."""
        matrix = quantifier.calculate_risk_matrix(sample_cves, sample_assets)

        scores = [entry.aggregate_risk_score for entry in matrix]
        assert scores == sorted(scores, reverse=True)

    def test_empty_cve_list(self, quantifier, sample_assets):
        """Test handling of empty CVE list."""
        empty_cves = CVEList(cves=[])
        matrix = quantifier.calculate_risk_matrix(empty_cves, sample_assets)
        assert matrix == []

    def test_empty_asset_inventory(self, quantifier, sample_cves):
        """Test handling of empty asset inventory."""
        empty_assets = AssetInventory(assets=[])
        matrix = quantifier.calculate_risk_matrix(sample_cves, empty_assets)
        assert matrix == []

    def test_quantify_returns_statistics(self, quantifier, sample_cves, sample_assets):
        """Test quantify returns result with statistics."""
        result = quantifier.quantify(sample_cves, sample_assets)

        assert result.total_cves == 3
        assert result.high_risk_count == 1  # CVE-2024-00001 (CVSS 9.8)
        assert result.medium_risk_count == 1  # CVE-2024-00002 (CVSS 5.5)
        assert result.low_risk_count == 1  # CVE-2024-00003 (CVSS 3.0)
        assert result.avg_exposure_days > 0

    def test_subsystem_risk_breakdown(self, quantifier, sample_cves, sample_assets):
        """Test subsystem risk breakdown in matrix entry."""
        matrix = quantifier.calculate_risk_matrix(sample_cves, sample_assets)

        # Highest risk CVE should have subsystem risks
        entry = matrix[0]
        assert "HIS住院" in entry.subsystem_risks  # Highest weight subsystem
        assert entry.subsystem_risks["HIS住院"] >= entry.subsystem_risks["LIS"]

    def test_degradation_path_no_published_date(self, quantifier):
        """Test degradation when published_date is missing."""
        cve_no_date = CVEList(cves=[
            CVEInput(
                cve_id="CVE-2024-99999",
                cvss_base_score=7.0,
                published_date=None
            )
        ])
        assets = AssetInventory(assets=[
            AssetInput(asset_id="A1", subsystem="HIS", business_weight=0.8)
        ])

        matrix = quantifier.calculate_risk_matrix(cve_no_date, assets)
        assert len(matrix) == 1
        assert matrix[0].exposure_days == 0  # Default to 0

    def test_risk_score_with_old_cve(self, quantifier):
        """Test risk calculation for old CVE with high exposure."""
        old_cve = CVEList(cves=[
            CVEInput(
                cve_id="CVE-2020-00001",
                cvss_base_score=7.0,
                published_date="2020-01-01T00:00:00Z"
            )
        ])
        assets = AssetInventory(assets=[
            AssetInput(asset_id="A1", subsystem="HIS", business_weight=1.0)
        ])

        matrix = quantifier.calculate_risk_matrix(old_cve, assets)
        entry = matrix[0]

        # Old CVE should have higher risk due to exposure coefficient
        assert entry.exposure_days > 1500  # ~4+ years
        # With exposure coefficient, risk should be higher than CVSS * weight alone
        assert entry.aggregate_risk_score >= 7.0 * 1.0  # At least base score * weight