"""CSV report exporter."""

import csv
import io
from typing import Optional

from his_vuln_risk_quant.src.models.risk import RiskMatrixEntry, RiskQuantificationResult


class CsvExporter:
    """Exports risk quantification results to CSV format."""

    # CSV column headers
    HEADERS = [
        "CVE编号",
        "子系统",
        "CVSS评分",
        "业务影响权重",
        "风险分",
        "优先级",
        "漏洞等级",
        "暴露天数",
        "修复建议",
    ]

    def __init__(self):
        """Initialize CsvExporter."""
        pass

    def export(self, result: RiskQuantificationResult) -> str:
        """Export quantification result to CSV string with UTF-8 BOM.

        Args:
            result: RiskQuantificationResult to export

        Returns:
            CSV string with UTF-8 BOM for Excel compatibility
        """
        output = io.StringIO()
        # Write UTF-8 BOM for Excel compatibility
        output.write("\ufeff")

        writer = csv.writer(output)

        # Write header
        writer.writerow(self.HEADERS)

        # Collect all subsystem risks per CVE
        for entry in result.matrix:
            # Each CVE may affect multiple subsystems
            if entry.subsystem_risks:
                for subsystem, risk_score in sorted(entry.subsystem_risks.items()):
                    writer.writerow(self._build_row(entry, subsystem, risk_score))
            else:
                # CVE with no subsystem breakdown
                writer.writerow(self._build_row(entry, "", 0.0))

            # Write subtotal row for this CVE's subsystems
            subtotal_row = self._build_subtotal_row(entry)
            if subtotal_row:
                writer.writerow(subtotal_row)

        return output.getvalue()

    def _build_row(
        self, entry: RiskMatrixEntry, subsystem: str, risk_score: float
    ) -> list:
        """Build a single data row for a CVE-subsystem pair.

        Args:
            entry: RiskMatrixEntry containing CVE data
            subsystem: Subsystem name
            risk_score: Computed risk score for this subsystem

        Returns:
            List of column values
        """
        # Find business weight for this subsystem from aggregate
        # We store risk_score directly; business weight can be derived
        # from risk_score / cvss_base_score / exposure (if available)
        business_weight = self._derive_business_weight(entry, subsystem)

        return [
            entry.cve_id,
            subsystem,
            f"{entry.cvss_base_score:.1f}",
            f"{business_weight:.2f}",
            f"{risk_score:.2f}",
            entry.priority_rank,
            entry.severity,
            entry.exposure_days,
            entry.patch_urgency,
        ]

    def _derive_business_weight(self, entry: RiskMatrixEntry, subsystem: str) -> float:
        """Derive approximate business weight for a subsystem from risk score.

        If we have cvss and risk_score: weight = risk_score / (cvss * exposure_coef)
        Simplified: estimate from aggregate distribution.

        Args:
            entry: RiskMatrixEntry
            subsystem: Subsystem name

        Returns:
            Estimated business weight (0.0-1.0)
        """
        if not entry.subsystem_risks or subsystem not in entry.subsystem_risks:
            return 0.0

        risk_score = entry.subsystem_risks[subsystem]
        if entry.cvss_base_score <= 0 or entry.exposure_days <= 0:
            return 0.5

        # Simple estimation: risk = cvss * weight * exposure_coef
        # exposure_coef is typically based on days (e.g., 1 + days/365)
        exposure_coef = 1.0 + entry.exposure_days / 365.0
        weight = risk_score / (entry.cvss_base_score * exposure_coef)
        return min(max(weight, 0.0), 1.0)

    def _build_subtotal_row(self, entry: RiskMatrixEntry) -> Optional[list]:
        """Build a subtotal row for a CVE (all its subsystems aggregated).

        Args:
            entry: RiskMatrixEntry

        Returns:
            Subtotal row list, or None if no subsystems
        """
        if not entry.subsystem_risks or len(entry.subsystem_risks) <= 1:
            return None

        subsystems = list(entry.subsystem_risks.keys())
        return [
            f"{entry.cve_id} [小计]",
            " / ".join(subsystems),
            f"{entry.cvss_base_score:.1f}",
            "",
            f"{entry.aggregate_risk_score:.2f}",
            "",
            "",
            entry.exposure_days,
            "",
        ]

    def export_matrix_only(self, entries: list[RiskMatrixEntry]) -> str:
        """Export a list of RiskMatrixEntry directly (without RiskQuantificationResult).

        Args:
            entries: List of RiskMatrixEntry to export

        Returns:
            CSV string with UTF-8 BOM
        """
        output = io.StringIO()
        output.write("\ufeff")

        writer = csv.writer(output)
        writer.writerow(self.HEADERS)

        for entry in entries:
            if entry.subsystem_risks:
                for subsystem, risk_score in sorted(entry.subsystem_risks.items()):
                    writer.writerow(self._build_row(entry, subsystem, risk_score))
            else:
                writer.writerow(self._build_row(entry, "", 0.0))

        return output.getvalue()

    def export_to_file(self, result: RiskQuantificationResult, file_path: str) -> None:
        """Export to a CSV file with UTF-8 BOM.

        Args:
            result: RiskQuantificationResult to export
            file_path: Output file path
        """
        content = self.export(result)
        with open(file_path, "w", encoding="utf-8-sig", newline="") as f:
            f.write(content)
