"""Asset data models with Pydantic validation."""

from typing import Optional
from pydantic import BaseModel, Field, field_validator


class AssetInput(BaseModel):
    """Input model for a single asset (user-provided)."""

    asset_id: str = Field(..., description="Unique asset identifier")
    subsystem: str = Field(..., description="Subsystem name, e.g., HIS门诊, LIS, PACS")
    deployment_location: Optional[str] = Field(None, description="Physical deployment location")
    business_weight: float = Field(..., ge=0.0, le=1.0, description="Business impact weight (0.0-1.0)")

    @field_validator("subsystem")
    @classmethod
    def validate_subsystem(cls, v: str) -> str:
        """Validate subsystem is not empty."""
        if not v or not v.strip():
            raise ValueError("Subsystem cannot be empty")
        return v.strip()

    @field_validator("business_weight")
    @classmethod
    def validate_business_weight(cls, v: float) -> float:
        """Validate business weight is in range 0-1."""
        if v < 0.0 or v > 1.0:
            raise ValueError(f"Business weight must be between 0.0 and 1.0, got {v}")
        return v


class AssetRecord(BaseModel):
    """Internal record for an asset with normalized data."""

    asset_id: str
    subsystem: str
    deployment_location: Optional[str] = None
    business_weight: float
    asset_type: str = Field(default="unknown", description="Type of asset (server, workstation, software)")


class AssetInventory(BaseModel):
    """A collection of assets for batch processing."""

    assets: list[AssetInput] = Field(default_factory=list, description="List of asset inputs")
    version: str = Field(default="1.0", description="Inventory format version")

    def __len__(self) -> int:
        return len(self.assets)

    def get_subsystems(self) -> set[str]:
        """Get unique subsystem names."""
        return {asset.subsystem for asset in self.assets}