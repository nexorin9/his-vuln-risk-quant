"""Tests for CSV exporter."""

import pytest
import csv
import io
import tempfile
import os
from datetime import datetime

from src.report.csv_exporter import CsvExporter
from src.models.risk import RiskMatrixEntry, RiskQuantificationResult


class TestCsvExporter:
    """Tests for CsvExporter class."""

    @pytest.fixture
    def sample_result(self):
        """Create sample RiskQuantificationResult with mixed subsystems."""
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
            RiskMatrixEntry(
                cve_id="CVE-2024-00003",
                cvss_base_score=3.0,
                severity="LOW",
                affected_component="nginx",
                published_date=datetime(2024, 9, 1),
                description="Information disclosure",
                subsystem_risks={"电子病历": 2.1, "PACS": 1.8, "医保结算": 2.5},
                aggregate_risk_score=2.5,
                priority_rank=3,
                patch_urgency="ACCEPTABLE",
                exposure_days=10,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            ),
        ]
        return RiskQuantificationResult(
            matrix=matrix,
            total_cves=3,
            high_risk_count=1,
            medium_risk_count=1,
            low_risk_count=1,
            avg_exposure_days=46.67
        )

    @pytest.fixture
    def exporter(self):
        """Create CsvExporter instance."""
        return CsvExporter()

    def _parse_csv(self, csv_content: str) -> list[dict]:
        """Parse CSV content into list of row dicts."""
        # Remove UTF-8 BOM if present
        if csv_content.startswith("\ufeff"):
            csv_content = csv_content[1:]
        reader = csv.DictReader(io.StringIO(csv_content))
        return list(reader)

    def test_export_returns_csv_string(self, exporter, sample_result):
        """Test that export returns a CSV string."""
        output = exporter.export(sample_result)
        assert isinstance(output, str)
        assert len(output) > 0

    def test_export_has_utf8_bom(self, exporter, sample_result):
        """Test that output starts with UTF-8 BOM."""
        output = exporter.export(sample_result)
        assert output.startswith("\ufeff")

    def test_export_header_row(self, exporter, sample_result):
        """Test that CSV header is correct."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        headers = list(parsed[0].keys())
        assert "CVE编号" in headers
        assert "子系统" in headers
        assert "CVSS评分" in headers
        assert "业务影响权重" in headers
        assert "风险分" in headers
        assert "优先级" in headers

    def test_export_all_cves_present(self, exporter, sample_result):
        """Test that all CVEs appear in the output."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        cve_ids = set(row["CVE编号"].replace(" [小计]", "") for row in parsed)
        assert "CVE-2024-00001" in cve_ids
        assert "CVE-2024-00002" in cve_ids
        assert "CVE-2024-00003" in cve_ids

    def test_export_subsystem_breakdown(self, exporter, sample_result):
        """Test that CVE with multiple subsystems has multiple rows."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        # CVE-2024-00001 affects HIS门诊 and HIS住院 (2 subsystems)
        cve1_rows = [row for row in parsed if row["CVE编号"] == "CVE-2024-00001"]
        assert len(cve1_rows) >= 2

        # CVE-2024-00002 affects only LIS (1 subsystem, no subtotal)
        cve2_rows = [row for row in parsed if row["CVE编号"] == "CVE-2024-00002"]
        assert len(cve2_rows) == 1

    def test_export_subtotal_row(self, exporter, sample_result):
        """Test subtotal row for CVE with multiple subsystems."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        # CVE-2024-00001 has subtotal row
        subtotal_rows = [row for row in parsed if "[小计]" in row["CVE编号"]]
        assert len(subtotal_rows) >= 1

        # CVE-2024-00003 has subtotal row (3 subsystems)
        cve3_subtotal = [row for row in parsed if row["CVE编号"] == "CVE-2024-00003 [小计]"]
        assert len(cve3_subtotal) == 1

    def test_export_risk_scores(self, exporter, sample_result):
        """Test that risk scores are correctly formatted."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        for row in parsed:
            if row["风险分"]:
                score = float(row["风险分"])
                assert score >= 0.0

    def test_export_cvss_scores(self, exporter, sample_result):
        """Test that CVSS scores are in valid range."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        for row in parsed:
            if row["CVSS评分"]:
                score = float(row["CVSS评分"])
                assert 0.0 <= score <= 10.0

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
        parsed = self._parse_csv(output)

        # Only data rows (header is not included in DictReader output)
        # Empty matrix = no data rows, only header in CSV
        assert len(parsed) == 0

    def test_export_single_subsystem_no_subtotal(self, exporter):
        """Test that single-subsystem CVEs don't get subtotal row."""
        result = RiskQuantificationResult(
            matrix=[
                RiskMatrixEntry(
                    cve_id="CVE-2024-99999",
                    cvss_base_score=7.0,
                    severity="HIGH",
                    subsystem_risks={"HIS门诊": 6.5},
                    aggregate_risk_score=6.5,
                    priority_rank=1,
                    patch_urgency="IMMEDIATE",
                    exposure_days=50
                )
            ],
            total_cves=1,
            high_risk_count=1,
            medium_risk_count=0,
            low_risk_count=0,
            avg_exposure_days=50.0
        )

        output = exporter.export(result)
        parsed = self._parse_csv(output)

        # No subtotal row for single subsystem
        subtotal_rows = [row for row in parsed if "[小计]" in row["CVE编号"]]
        assert len(subtotal_rows) == 0

        # Only the data row
        data_rows = [row for row in parsed if row["CVE编号"] == "CVE-2024-99999"]
        assert len(data_rows) == 1

    def test_export_to_file(self, exporter, sample_result):
        """Test exporting to a file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = os.path.join(tmpdir, "risk_report.csv")
            exporter.export_to_file(sample_result, file_path)

            assert os.path.exists(file_path)

            with open(file_path, "r", encoding="utf-8-sig") as f:
                content = f.read()

            parsed = self._parse_csv(content)
            assert len(parsed) > 1  # Header + at least one data row

    def test_export_matrix_only(self, exporter, sample_result):
        """Test exporting matrix entries directly."""
        output = exporter.export_matrix_only(sample_result.matrix)
        assert isinstance(output, str)
        assert "\ufeff" in output

        parsed = self._parse_csv(output)
        assert len(parsed) >= 3  # At least 3 data rows

    def test_export_no_subsystem_risks(self, exporter):
        """Test CVE with empty subsystem_risks."""
        result = RiskQuantificationResult(
            matrix=[
                RiskMatrixEntry(
                    cve_id="CVE-2024-NOSUB",
                    cvss_base_score=5.0,
                    severity="MEDIUM",
                    subsystem_risks={},
                    aggregate_risk_score=0.0,
                    priority_rank=1,
                    patch_urgency="WITHIN_MONTH",
                    exposure_days=20
                )
            ],
            total_cves=1,
            high_risk_count=0,
            medium_risk_count=1,
            low_risk_count=0,
            avg_exposure_days=20.0
        )

        output = exporter.export(result)
        parsed = self._parse_csv(output)

        # DictReader returns only data rows (header is not included)
        row = parsed[0]  # First data row (header not included in list)
        assert row["CVE编号"] == "CVE-2024-NOSUB"
        assert row["子系统"] == ""

    def test_business_weight_derivation(self, exporter):
        """Test business weight is in valid range."""
        result = RiskQuantificationResult(
            matrix=[
                RiskMatrixEntry(
                    cve_id="CVE-2024-WEIGHT",
                    cvss_base_score=7.0,
                    severity="HIGH",
                    subsystem_risks={"HIS门诊": 5.0},
                    aggregate_risk_score=5.0,
                    priority_rank=1,
                    patch_urgency="IMMEDIATE",
                    exposure_days=100
                )
            ],
            total_cves=1,
            high_risk_count=1,
            medium_risk_count=0,
            low_risk_count=0,
            avg_exposure_days=100.0
        )

        output = exporter.export(result)
        parsed = self._parse_csv(output)

        for row in parsed:
            if row["业务影响权重"]:
                weight = float(row["业务影响权重"])
                assert 0.0 <= weight <= 1.0

    def test_export_priority_order(self, exporter, sample_result):
        """Test that priority rank is correctly assigned."""
        output = exporter.export(sample_result)
        parsed = self._parse_csv(output)

        # Find first occurrence of each CVE
        seen = {}
        for row in parsed:
            cve_id = row["CVE编号"].replace(" [小计]", "")
            if cve_id not in seen and row["优先级"]:
                seen[cve_id] = int(row["优先级"])

        # Priority should be 1 for highest risk
        assert seen["CVE-2024-00001"] == 1
        assert seen["CVE-2024-00002"] == 2
