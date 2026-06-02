"""HTML report exporter."""

from typing import Optional

from his_vuln_risk_quant.src.models.risk import RiskQuantificationResult


class HtmlExporter:
    """Exports risk quantification results to HTML format."""

    def __init__(self, template_path: Optional[str] = None):
        """Initialize with optional custom template path.

        Args:
            template_path: Path to custom Jinja2 template. Defaults to templates/risk_report.html.
        """
        self.template_path = template_path or "templates/risk_report.html"

    def _load_template(self) -> str:
        """Load HTML template content."""
        import os
        if not os.path.exists(self.template_path):
            raise FileNotFoundError(f"Template not found: {self.template_path}")
        with open(self.template_path, "r", encoding="utf-8") as f:
            return f.read()

    def _get_severity_color(self, severity: str) -> str:
        """Get color code for severity level."""
        colors = {
            "HIGH": "#dc2626",
            "MEDIUM": "#f59e0b",
            "LOW": "#22c55e"
        }
        return colors.get(severity.upper(), "#6b7280")

    def _get_risk_color(self, risk_score: float) -> str:
        """Get color code for risk score."""
        if risk_score >= 7.0:
            return "#dc2626"
        elif risk_score >= 4.0:
            return "#f59e0b"
        return "#22c55e"

    def export(self, result: RiskQuantificationResult) -> str:
        """Export quantification result to HTML string.

        Args:
            result: RiskQuantificationResult to export

        Returns:
            HTML string representation
        """
        try:
            from jinja2 import Template
        except ImportError:
            return self._fallback_export(result)

        try:
            template_content = self._load_template()
        except FileNotFoundError:
            return self._fallback_export(result)

        template_content = self._load_template()
        template = Template(template_content)

        # Prepare subsystem summary
        subsystems = set()
        for entry in result.matrix:
            subsystems.update(entry.subsystem_risks.keys())

        subsystem_summary = {}
        for subsystem in sorted(subsystems):
            subsystem_entries = [
                e for e in result.matrix if subsystem in e.subsystem_risks
            ]
            if subsystem_entries:
                max_risk = max(e.subsystem_risks[subsystem] for e in subsystem_entries)
                avg_risk = sum(e.subsystem_risks[subsystem] for e in subsystem_entries) / len(subsystem_entries)
                subsystem_summary[subsystem] = {
                    "max_risk_score": round(max_risk, 2),
                    "avg_risk_score": round(avg_risk, 2),
                    "cve_count": len(subsystem_entries)
                }

        # Top remediations
        top_remediations = []
        for entry in result.matrix[:5]:
            top_remediations.append({
                "cve_id": entry.cve_id,
                "cvss_base_score": entry.cvss_base_score,
                "risk_score": entry.aggregate_risk_score,
                "patch_urgency": entry.patch_urgency,
                "affected_subsystems": list(entry.subsystem_risks.keys()),
                "severity_color": self._get_severity_color(entry.severity)
            })

        html = template.render(
            result=result,
            subsystem_summary=subsystem_summary,
            top_remediations=top_remediations,
            get_severity_color=self._get_severity_color,
            get_risk_color=self._get_risk_color
        )
        return html

    def _fallback_export(self, result: RiskQuantificationResult) -> str:
        """Fallback HTML export without Jinja2."""
        lines = [
            "<!DOCTYPE html>",
            "<html><head><meta charset='utf-8'><title>风险报告</title>",
            "<style>",
            "body{font-family:system-ui,sans-serif;margin:40px;}",
            "table{border-collapse:collapse;width:100%;}",
            "th,td{border:1px solid #ddd;padding:8px;text-align:left;}",
            "th{background:#1a1a1a;color:#fff;}",
            ".high{color:#dc2626;}.medium{color:#f59e0b;}.low{color:#22c55e;}",
            "</style></head><body>",
            "<h1>漏洞风险量化报告</h1>",
            f"<p>生成时间: {result.generated_at.strftime('%Y-%m-%d %H:%M:%S')}</p>",
            "<h2>统计摘要</h2>",
            f"<ul><li>总计漏洞: {result.total_cves}</li>",
            f"<li>高危: {result.high_risk_count}</li>",
            f"<li>中危: {result.medium_risk_count}</li>",
            f"<li>低危: {result.low_risk_count}</li></ul>",
            "<h2>风险矩阵</h2>",
            "<table><tr><th>CVE编号</th><th>CVSS</th><th>严重性</th><th>风险分</th><th>受影响子系统</th></tr>"
        ]
        for entry in result.matrix:
            color = self._get_severity_color(entry.severity)
            subsystems = ", ".join(entry.subsystem_risks.keys())
            lines.append(
                f"<tr><td>{entry.cve_id}</td>"
                f"<td>{entry.cvss_base_score}</td>"
                f"<td style='color:{color}'>{entry.severity}</td>"
                f"<td>{entry.aggregate_risk_score}</td>"
                f"<td>{subsystems}</td></tr>"
            )
        lines.append("</table></body></html>")
        return "\n".join(lines)