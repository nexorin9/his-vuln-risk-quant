"""Risk quantification engine - core non-trivial module.

Computes: risk_score = CVSS_base × business_weight × exposure_coefficient
where exposure_coefficient = 1 + log(1 + days_since_published) / 10
"""

from datetime import datetime
from typing import Optional
import math

from his_vuln_risk_quant.src.models.cve import CVEInput, CVERecord, CVEList
from his_vuln_risk_quant.src.models.asset import AssetInput, AssetRecord, AssetInventory
from his_vuln_risk_quant.src.models.risk import RiskMatrixEntry, RiskQuantificationResult


class RiskQuantifier:
    """Quantifies vulnerability risk across assets and subsystems."""

    def __init__(self, exposure_coefficient_base: float = 1.0):
        """Initialize with configurable exposure coefficient base.

        Args:
            exposure_coefficient_base: Base multiplier for exposure time.
                Higher values increase weight of exposure time.
        """
        self.exposure_coefficient_base = exposure_coefficient_base

    def _compute_exposure_coefficient(self, days_since_published: int) -> float:
        """Compute exposure coefficient from days since publication.

        Formula: 1 + log(1 + days) / 10
        This provides diminishing returns for very old vulnerabilities.
        """
        if days_since_published <= 0:
            return 1.0
        return 1.0 + math.log(1 + days_since_published) / 10

    def _compute_risk_score(
        self,
        cvss_base_score: float,
        business_weight: float,
        days_since_published: int
    ) -> float:
        """Compute raw risk score.

        Formula: CVSS × business_weight × exposure_coefficient
        """
        exposure_coeff = self._compute_exposure_coefficient(days_since_published)
        return cvss_base_score * business_weight * exposure_coeff

    def _determine_risk_level(self, risk_score: float) -> str:
        """Determine risk level category from raw score."""
        if risk_score >= 7.0:
            return "HIGH"
        elif risk_score >= 4.0:
            return "MEDIUM"
        else:
            return "LOW"

    def _determine_patch_urgency(
        self,
        cvss_score: float,
        risk_level: str,
        days_since_published: int
    ) -> str:
        """Determine patch urgency recommendation."""
        # IMMEDIATE: HIGH risk with high CVSS or very old
        if risk_level == "HIGH" and (cvss_score >= 9.0 or days_since_published > 365):
            return "IMMEDIATE"
        # WITHIN_WEEK: HIGH risk or old MEDIUM
        if risk_level == "HIGH" or days_since_published > 180:
            return "WITHIN_WEEK"
        # WITHIN_MONTH: MEDIUM risk
        if risk_level == "MEDIUM":
            return "WITHIN_MONTH"
        # ACCEPTABLE: LOW risk
        return "ACCEPTABLE"

    def calculate_risk_matrix(
        self,
        cve_list: CVEList,
        asset_inventory: AssetInventory
    ) -> list[RiskMatrixEntry]:
        """Calculate risk matrix from CVEs and assets.

        Args:
            cve_list: List of CVE inputs
            asset_inventory: List of asset inputs

        Returns:
            List of RiskMatrixEntry sorted by aggregate_risk_score descending
        """
        if not cve_list.cves or not asset_inventory.assets:
            return []

        # Group assets by subsystem
        subsystem_assets: dict[str, list[AssetInput]] = {}
        for asset in asset_inventory.assets:
            if asset.subsystem not in subsystem_assets:
                subsystem_assets[asset.subsystem] = []
            subsystem_assets[asset.subsystem].append(asset)

        # For each CVE, compute risk per subsystem
        cve_entries: list[RiskMatrixEntry] = []

        for cve_input in cve_list.cves:
            # Compute days since published
            days_since = 0
            if cve_input.published_date:
                try:
                    pub_date = datetime.fromisoformat(cve_input.published_date.replace("Z", "+00:00"))
                    if pub_date.tzinfo:
                        pub_date = pub_date.replace(tzinfo=None)
                    days_since = (datetime.now() - pub_date).days
                    if days_since < 0:
                        days_since = 0
                except (ValueError, AttributeError):
                    days_since = 0

            # Compute risk per subsystem
            subsystem_risks: dict[str, float] = {}
            max_risk = 0.0

            for subsystem, assets in subsystem_assets.items():
                # Use maximum business_weight within subsystem
                max_weight = max(asset.business_weight for asset in assets)

                risk_score = self._compute_risk_score(
                    cve_input.cvss_base_score,
                    max_weight,
                    days_since
                )

                subsystem_risks[subsystem] = round(risk_score, 2)
                if risk_score > max_risk:
                    max_risk = risk_score

            # Determine overall severity
            if cve_input.cvss_base_score >= 7.0:
                severity = "HIGH"
            elif cve_input.cvss_base_score >= 4.0:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            entry = RiskMatrixEntry(
                cve_id=cve_input.cve_id,
                cvss_base_score=cve_input.cvss_base_score,
                severity=severity,
                affected_component=cve_input.affected_component,
                published_date=datetime.fromisoformat(cve_input.published_date.replace("Z", "+00:00")) if cve_input.published_date else None,
                description=cve_input.description,
                subsystem_risks=subsystem_risks,
                aggregate_risk_score=round(max_risk, 2),
                priority_rank=0,  # Will be set after sorting
                patch_urgency=self._determine_patch_urgency(
                    cve_input.cvss_base_score,
                    severity,
                    days_since
                ),
                exposure_days=days_since,
                cvss_vector=cve_input.cvss_vector
            )
            cve_entries.append(entry)

        # Sort by aggregate_risk_score descending and assign priority ranks
        cve_entries.sort(key=lambda x: x.aggregate_risk_score, reverse=True)
        for i, entry in enumerate(cve_entries):
            entry.priority_rank = i + 1

        return cve_entries

    def quantify(
        self,
        cve_list: CVEList,
        asset_inventory: AssetInventory
    ) -> RiskQuantificationResult:
        """Main entry point for risk quantification.

        Returns complete result with matrix and statistics.
        """
        matrix = self.calculate_risk_matrix(cve_list, asset_inventory)

        # Compute statistics
        high_count = sum(1 for e in matrix if e.severity == "HIGH")
        medium_count = sum(1 for e in matrix if e.severity == "MEDIUM")
        low_count = sum(1 for e in matrix if e.severity == "LOW")

        avg_exposure = 0.0
        if matrix:
            avg_exposure = sum(e.exposure_days for e in matrix) / len(matrix)

        return RiskQuantificationResult(
            matrix=matrix,
            total_cves=len(matrix),
            high_risk_count=high_count,
            medium_risk_count=medium_count,
            low_risk_count=low_count,
            avg_exposure_days=round(avg_exposure, 1)
        )