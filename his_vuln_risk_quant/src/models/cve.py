"""CVE data models with Pydantic validation."""

import re
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, field_validator


class CVEInput(BaseModel):
    """Input model for CVE data (user-provided or from API)."""

    cve_id: str = Field(..., description="CVE identifier, e.g., CVE-2024-12345")
    cvss_base_score: float = Field(..., ge=0.0, le=10.0, description="CVSS base score (0.0-10.0)")
    cvss_vector: Optional[str] = Field(None, description="CVSS vector string")
    published_date: Optional[str] = Field(None, description="Publication date in ISO format")
    affected_component: Optional[str] = Field(None, description="Affected software/component")
    description: Optional[str] = Field(None, description="CVE description")

    @field_validator("cve_id")
    @classmethod
    def validate_cve_id(cls, v: str) -> str:
        """Validate CVE ID format: CVE-YYYY-NNNNN"""
        pattern = r"^CVE-\d{4}-\d{4,}$"
        if not re.match(pattern, v):
            raise ValueError(f"Invalid CVE ID format: {v}. Expected CVE-YYYY-NNNNN")
        return v

    @field_validator("cvss_base_score")
    @classmethod
    def validate_cvss_score(cls, v: float) -> float:
        """Validate CVSS score is in range 0-10."""
        if v < 0.0 or v > 10.0:
            raise ValueError(f"CVSS score must be between 0.0 and 10.0, got {v}")
        return v


class CVERecord(BaseModel):
    """Internal record for a CVE with enriched data."""

    cve_id: str
    cvss_base_score: float
    cvss_vector: Optional[str] = None
    published_date: Optional[datetime] = None
    affected_component: Optional[str] = None
    description: Optional[str] = None

    # Computed fields
    severity: str = Field(default="UNKNOWN", description="HIGH/MEDIUM/LOW based on CVSS")
    days_since_published: Optional[int] = Field(None, description="Days since publication")

    def __init__(self, **data):
        super().__init__(**data)
        # Compute severity from cvss_base_score if UNKNOWN
        if self.severity == "UNKNOWN" and self.cvss_base_score is not None:
            if self.cvss_base_score >= 7.0:
                object.__setattr__(self, 'severity', 'HIGH')
            elif self.cvss_base_score >= 4.0:
                object.__setattr__(self, 'severity', 'MEDIUM')
            else:
                object.__setattr__(self, 'severity', 'LOW')

        # Compute days_since_published if published_date is set
        if self.published_date and isinstance(self.published_date, datetime):
            now = datetime.now()
            # Make now offset-aware if published_date is offset-aware
            if self.published_date.tzinfo is not None and now.tzinfo is None:
                from datetime import timezone
                now = now.replace(tzinfo=timezone.utc)
            delta = now - self.published_date
            object.__setattr__(self, 'days_since_published', delta.days)


class CVEList(BaseModel):
    """A list of CVE records for batch processing."""

    cves: list[CVEInput] = Field(default_factory=list, description="List of CVE inputs")

    def __len__(self) -> int:
        return len(self.cves)