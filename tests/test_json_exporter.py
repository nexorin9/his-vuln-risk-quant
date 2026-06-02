"""Tests for JSON exporter."""

import pytest
import json
import tempfile
import os
from datetime import datetime

from src.report.json_exporter import JsonExporter
from src.models.risk import RiskMatrixEntry, RiskQuantificationResult


class TestJsonExporter:
    """Tests for JsonExporter class."""

    @pytest.fixture
    def sample_result(self):
        """Create sample RiskQuantificationResult."""
        matrix = [
            RiskMatrixEntry(
                cve_id="CVE-2024-00001",
                cvss_base_score=9.8,
                severity="HIGH",
                affected_component="OpenSSH",
                published_date=datetime(2024, 1, 1),
                description="Remote code execution",
                subsystem_risks={"HIS门诊": 8.5, "HIS住院": 9.2},
                aggregate_risk_score=9.2,
                priority_rank=1,
                patch_urgency="IMMEDIATE",
                exposure_days=100,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            ),
            RiskMatrixEntry(
                cve_id="CVE-2024-00002",
                cvss_base_score=5.5,
                severity="MEDIUM",
                affected_component="MySQL",
                published_date=datetime(2024, 6, 1),
                description="SQL injection",
                subsystem_risks={"LIS": 4.2},
                aggregate_risk_score=4.2,
                priority_rank=2,
                patch_urgency="WITHIN_MONTH",
                exposure_days=30
            ),
        ]
        return RiskQuantificationResult(
            matrix=matrix,
            total_cves=2,
            high_risk_count=1,
            medium_risk_count=1,
            low_risk_count=0,
            avg_exposure_days=65.0
        )

    @pytest.fixture
    def exporter(self):
        """Create JsonExporter instance."""
        return JsonExporter()

    def test_export_returns_valid_json(self, exporter, sample_result):
        """Test that export returns valid JSON string."""
        output = exporter.export(sample_result)

        # Should be valid JSON
        parsed = json.loads(output)
        assert isinstance(parsed, dict)

    def test_export_contains_required_fields(self, exporter, sample_result):
        """Test that output contains all required schema fields."""
        output = exporter.export(sample_result)
        parsed = json.loads(output)

        # Check top-level fields
        assert "report_metadata" in parsed
        assert "summary" in parsed
        assert "subsystem_summary" in parsed
        assert "vulnerability_list" in parsed
        assert "top_remediation_suggestions" in parsed

    def test_export_summary_correct(self, exporter, sample_result):
        """Test that summary section is correct."""
        output = exporter.export(sample_result)
        parsed = json.loads(output)

        summary = parsed["summary"]
        assert summary["total_cves"] == 2
        assert summary["high_risk_count"] == 1
        assert summary["medium_risk_count"] == 1
        assert summary["low_risk_count"] == 0
        assert summary["avg_exposure_days"] == 65.0

    def test_export_subsystem_summary(self, exporter, sample_result):
        """Test subsystem summary generation."""
        output = exporter.export(sample_result)
        parsed = json.loads(output)

        subsystems = parsed["subsystem_summary"]
        # Should have 3 subsystems: HIS门诊, HIS住院, LIS
        assert "HIS门诊" in subsystems
        assert "HIS住院" in subsystems
        assert "LIS" in subsystems

        # Check subsystem structure
        for name, info in subsystems.items():
            assert "max_risk_score" in info
            assert "avg_risk_score" in info
            assert "cve_count" in info

    def test_export_vulnerability_list(self, exporter, sample_result):
        """Test vulnerability list export."""
        output = exporter.export(sample_result)
        parsed = json.loads(output)

        vulns = parsed["vulnerability_list"]
        assert len(vulns) == 2

        # Check first CVE (highest priority)
        cve1 = vulns[0]
        assert cve1["cve_id"] == "CVE-2024-00001"
        assert cve1["cvss_base_score"] == 9.8
        assert cve1["severity"] == "HIGH"
        assert cve1["priority_rank"] == 1
        assert cve1["aggregate_risk_score"] == 9.2
        assert cve1["patch_urgency"] == "IMMEDIATE"
        assert "HIS门诊" in cve1["subsystem_risks"]
        assert "HIS住院" in cve1["subsystem_risks"]

    def test_export_top_remediations(self, exporter, sample_result):
        """Test top remediation suggestions."""
        output = exporter.export(sample_result)
        parsed = json.loads(output)

        remediations = parsed["top_remediation_suggestions"]
        assert len(remediations) <= 5
        assert remediations[0]["cve_id"] == "CVE-2024-00001"
        assert remediations[0]["patch_urgency"] == "IMMEDIATE"

    def test_export_empty_matrix(self, exporter):
        """Test export with empty matrix."""
        result = RiskQuantificationResult(
            matrix=[],
            total_cves=0,
            high_risk_count=0,
            medium_risk_count=0,
            low_risk_count=0,
            avg_exposure_days=0.0
        )

        output = exporter.export(result)
        parsed = json.loads(output)

        assert parsed["summary"]["total_cves"] == 0
        assert parsed["vulnerability_list"] == []
        assert parsed["top_remediation_suggestions"] == []

    def test_save_to_db_and_load(self, sample_result):
        """Test saving to and loading from SQLite database."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_reports.db")
            exporter = JsonExporter(db_path=db_path)

            # Save report
            report_id = exporter.save_to_db(sample_result)
            assert report_id == 1

            # Load report
            loaded = exporter.load_from_db(report_id)
            assert loaded["summary"]["total_cves"] == 2
            assert len(loaded["vulnerability_list"]) == 2

    def test_load_nonexistent_report(self):
        """Test loading a report that doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_reports.db")
            exporter = JsonExporter(db_path=db_path)

            with pytest.raises(ValueError, match="not found"):
                exporter.load_from_db(999)

    def test_save_without_db_path(self, sample_result):
        """Test that saving without DB path raises error."""
        exporter = JsonExporter(db_path=None)

        with pytest.raises(ValueError, match="Database path not configured"):
            exporter.save_to_db(sample_result)

    def test_load_without_db_path(self):
        """Test that loading without DB path raises error."""
        exporter = JsonExporter(db_path=None)

        with pytest.raises(ValueError, match="Database path not configured"):
            exporter.load_from_db(1)

    def test_report_metadata(self, exporter, sample_result):
        """Test that report metadata is included."""
        output = exporter.export(sample_result)
        parsed = json.loads(output)

        metadata = parsed["report_metadata"]
        assert "generated_at" in metadata
        assert "report_version" in metadata
        assert "schema_version" in metadata