"""Tests for HTML exporter."""

import pytest
from datetime import datetime
from src.models.risk import RiskMatrixEntry, RiskQuantificationResult
from src.report.html_exporter import HtmlExporter


class TestHtmlExporter:
    """Test cases for HtmlExporter."""

    def _make_result(self) -> RiskQuantificationResult:
        """Create a sample RiskQuantificationResult for testing."""
        entries = [
            RiskMatrixEntry(
                cve_id="CVE-2021-44228",
                cvss_base_score=10.0,
                severity="HIGH",
                affected_component="log4j-core",
                published_date=datetime(2021, 12, 10),
                description="Log4j RCE vulnerability",
                subsystem_risks={"HIS门诊": 9.5, "HIS住院": 8.2},
                aggregate_risk_score=9.5,
                priority_rank=1,
                patch_urgency="IMMEDIATE",
                exposure_days=365,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H"
            ),
            RiskMatrixEntry(
                cve_id="CVE-2022-12345",
                cvss_base_score=5.0,
                severity="MEDIUM",
                affected_component="openssl",
                published_date=datetime(2022, 3, 15),
                description="OpenSSL buffer overflow",
                subsystem_risks={"LIS": 4.2, "PACS": 3.8},
                aggregate_risk_score=4.2,
                priority_rank=2,
                patch_urgency="WITHIN_WEEK",
                exposure_days=180,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N"
            ),
        ]
        return RiskQuantificationResult(
            matrix=entries,
            total_cves=2,
            high_risk_count=1,
            medium_risk_count=1,
            low_risk_count=0,
            avg_exposure_days=272.5
        )

    def test_export_returns_html_string(self, tmp_path):
        """Test that export returns an HTML string."""
        exporter = HtmlExporter()
        result = self._make_result()
        html = exporter.export(result)
        assert isinstance(html, str)
        assert "<!DOCTYPE html>" in html or "<html" in html

    def test_export_contains_report_title(self, tmp_path):
        """Test that exported HTML contains report title."""
        exporter = HtmlExporter()
        result = self._make_result()
        html = exporter.export(result)
        assert "漏洞风险量化报告" in html

    def test_export_contains_cve_data(self, tmp_path):
        """Test that exported HTML contains CVE data."""
        exporter = HtmlExporter()
        result = self._make_result()
        html = exporter.export(result)
        assert "CVE-2021-44228" in html
        assert "CVE-2022-12345" in html

    def test_export_contains_stats(self, tmp_path):
        """Test that exported HTML contains statistics."""
        exporter = HtmlExporter()
        result = self._make_result()
        html = exporter.export(result)
        assert "高危" in html
        assert "中危" in html

    def test_export_contains_subsystem_data(self, tmp_path):
        """Test that exported HTML contains subsystem data."""
        exporter = HtmlExporter()
        result = self._make_result()
        html = exporter.export(result)
        assert "HIS门诊" in html
        assert "HIS住院" in html

    def test_export_with_custom_template(self, tmp_path):
        """Test export with custom template path."""
        template = tmp_path / "custom.html"
        template.write_text("<html><body><h1>Custom Template</h1>{{ result.total_cves }}</body></html>", encoding="utf-8")
        exporter = HtmlExporter(template_path=str(template))
        result = self._make_result()
        html = exporter.export(result)
        assert "Custom Template" in html

    def test_export_with_missing_template_fallback(self, tmp_path, monkeypatch):
        """Test fallback when template file is missing."""
        monkeypatch.setattr("os.path.exists", lambda x: False)
        exporter = HtmlExporter(template_path="nonexistent/template.html")
        result = self._make_result()
        html = exporter.export(result)
        assert "漏洞风险量化报告" in html

    def test_get_severity_color(self):
        """Test severity color mapping."""
        exporter = HtmlExporter()
        assert exporter._get_severity_color("HIGH") == "#dc2626"
        assert exporter._get_severity_color("MEDIUM") == "#f59e0b"
        assert exporter._get_severity_color("LOW") == "#22c55e"
        assert exporter._get_severity_color("UNKNOWN") == "#6b7280"

    def test_get_risk_color(self):
        """Test risk score color mapping."""
        exporter = HtmlExporter()
        assert exporter._get_risk_color(8.0) == "#dc2626"
        assert exporter._get_risk_color(5.0) == "#f59e0b"
        assert exporter._get_risk_color(3.0) == "#22c55e"

    def test_export_empty_result(self, tmp_path):
        """Test export with empty result."""
        exporter = HtmlExporter()
        result = RiskQuantificationResult(
            matrix=[],
            total_cves=0,
            high_risk_count=0,
            medium_risk_count=0,
            low_risk_count=0,
            avg_exposure_days=0.0
        )
        html = exporter.export(result)
        assert isinstance(html, str)
        assert "<html" in html