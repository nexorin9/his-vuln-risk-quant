"""Risk quantification data models."""

from datetime import datetime
from typing import Optional, Literal
from pydantic import BaseModel, Field


class RiskScore(BaseModel):
    """Computed risk score for a single CVE-asset pair."""

    cve_id: str
    asset_id: str
    cvss_base_score: float
    business_weight: float
    exposure_days: int
    raw_risk_score: float = Field(..., description="CVSS × weight × exposure coefficient")

    risk_level: Literal["HIGH", "MEDIUM", "LOW"] = Field(..., description="Risk severity level")

    def __init__(self, **data):
        super().__init__(**data)
        # Compute risk_level from raw_risk_score if not set
        if self.risk_level == "UNKNOWN" and self.raw_risk_score is not None:
            if self.raw_risk_score >= 7.0:
                object.__setattr__(self, 'risk_level', 'HIGH')
            elif self.raw_risk_score >= 4.0:
                object.__setattr__(self, 'risk_level', 'MEDIUM')
            else:
                object.__setattr__(self, 'risk_level', 'LOW')


class RiskMatrixEntry(BaseModel):
    """Entry in the risk matrix: CVE with computed risk across assets."""

    cve_id: str
    cvss_base_score: float
    severity: str = Field(..., description="HIGH/MEDIUM/LOW")
    affected_component: Optional[str] = None
    published_date: Optional[datetime] = None
    description: Optional[str] = None

    # Per-subsystem risk breakdown
    subsystem_risks: dict[str, float] = Field(
        default_factory=dict,
        description="Risk score per subsystem"
    )

    # Aggregated risk score (highest across subsystems)
    aggregate_risk_score: float = Field(..., description="Highest subsystem risk score")

    # Priority rank (1 = highest risk)
    priority_rank: int = Field(..., description="Priority rank among all CVEs")

    # Recommendation
    patch_urgency: Literal["IMMEDIATE", "WITHIN_WEEK", "WITHIN_MONTH", "ACCEPTABLE"] = Field(
        ..., description="Patch urgency recommendation"
    )

    # Metadata
    exposure_days: int = Field(default=0, description="Days since CVE was published")
    cvss_vector: Optional[str] = None


class PatchPlan(BaseModel):
    """Patch plan for a CVE."""

    cve_id: str
    planned_fix_date: Optional[str] = Field(None, description="Planned fix date (YYYY-MM-DD)")
    actual_fix_date: Optional[str] = Field(None, description="Actual fix date")
    assigned_to: Optional[str] = Field(None, description="Person or team responsible")
    status: Literal["PLANNED", "IN_PROGRESS", "COMPLETED", "OVERDUE"] = Field(
        default="PLANNED",
        description="Patch status"
    )
    notes: Optional[str] = Field(None, description="Additional notes")

    def is_overdue(self) -> bool:
        """Check if patch plan is overdue."""
        if self.status == "COMPLETED":
            return False
        if not self.planned_fix_date:
            return False
        try:
            planned = datetime.strptime(self.planned_fix_date, "%Y-%m-%d")
            return datetime.now() > planned
        except ValueError:
            return False


class RiskQuantificationResult(BaseModel):
    """Complete result of risk quantification."""

    matrix: list[RiskMatrixEntry] = Field(default_factory=list)
    total_cves: int = 0
    high_risk_count: int = 0
    medium_risk_count: int = 0
    low_risk_count: int = 0
    avg_exposure_days: float = 0.0
    generated_at: datetime = Field(default_factory=datetime.now)