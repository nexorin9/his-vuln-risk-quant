"""Data models for HIS vulnerability risk quantification."""

from .cve import CVEInput, CVERecord, CVEList
from .asset import AssetInput, AssetRecord, AssetInventory
from .risk import RiskScore, RiskMatrixEntry, PatchPlan

__all__ = [
    "CVEInput",
    "CVERecord",
    "CVEList",
    "AssetInput",
    "AssetRecord",
    "AssetInventory",
    "RiskScore",
    "RiskMatrixEntry",
    "PatchPlan",
]