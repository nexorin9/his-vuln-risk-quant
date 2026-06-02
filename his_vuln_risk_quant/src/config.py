"""Configuration management for HIS Vuln Risk Quant."""

import yaml
from pathlib import Path
from typing import Optional
from dataclasses import dataclass


@dataclass
class AppConfig:
    """Application configuration."""
    cvss_thresholds: dict
    patch_deadlines: dict
    business_weights: dict
    exposure_coefficient: dict
    rate_limit: dict
    database: dict
    audit: dict

    @classmethod
    def load(cls, config_path: Path) -> "AppConfig":
        """Load configuration from YAML file."""
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")

        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        return cls(
            cvss_thresholds=data.get("cvss_thresholds", {}),
            patch_deadlines=data.get("patch_deadlines", {}),
            business_weights=data.get("business_weights", {}),
            exposure_coefficient=data.get("exposure_coefficient", {}),
            rate_limit=data.get("rate_limit", {}),
            database=data.get("database", {}),
            audit=data.get("audit", {}),
        )

    def save(self, config_path: Path) -> None:
        """Save configuration to YAML file."""
        data = {
            "cvss_thresholds": self.cvss_thresholds,
            "patch_deadlines": self.patch_deadlines,
            "business_weights": self.business_weights,
            "exposure_coefficient": self.exposure_coefficient,
            "rate_limit": self.rate_limit,
            "database": self.database,
            "audit": self.audit,
        }
        with open(config_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, allow_unicode=True, default_flow_style=False)

    @classmethod
    def default(cls) -> "AppConfig":
        """Create default configuration."""
        return cls(
            cvss_thresholds={"high": 7.0, "medium": 4.0, "low": 0.0},
            patch_deadlines={"critical": 7, "high": 30, "medium": 90},
            business_weights={
                "HIS门诊": 0.9,
                "HIS住院": 1.0,
                "LIS": 0.7,
                "PACS": 0.6,
                "电子病历": 0.95,
                "医保结算": 0.85,
            },
            exposure_coefficient={"days_0_30": 1.0, "days_31_90": 1.2, "days_91_plus": 1.5},
            rate_limit={"requests_per_minute": 60, "burst_size": 10},
            database={"path": "./data/vuln_quant.db", "max_connections": 10},
            audit={"path": "./logs/audit.log", "max_file_size_mb": 10, "max_backup_files": 5},
        )

    def set_business_weight(self, subsystem: str, weight: float) -> None:
        """Set business weight for a subsystem."""
        if not 0.0 <= weight <= 1.0:
            raise ValueError(f"Weight must be between 0.0 and 1.0, got {weight}")
        self.business_weights[subsystem] = weight

    def get_business_weight(self, subsystem: str) -> Optional[float]:
        """Get business weight for a subsystem."""
        return self.business_weights.get(subsystem)

    def reload(self, config_path: Optional[Path] = None) -> None:
        """Reload configuration from file (hot reload).

        Updates existing instance with fresh values from disk.
        Useful for CLI config changes without restart.
        """
        if config_path is None:
            config_path = Path("config.yaml")
        fresh = AppConfig.load(config_path)
        self.cvss_thresholds = fresh.cvss_thresholds
        self.patch_deadlines = fresh.patch_deadlines
        self.business_weights = fresh.business_weights
        self.exposure_coefficient = fresh.exposure_coefficient
        self.rate_limit = fresh.rate_limit
        self.database = fresh.database
        self.audit = fresh.audit

    @classmethod
    def from_file(cls, config_path: Path) -> "AppConfig":
        """Create AppConfig instance from file (factory method)."""
        return cls.load(config_path)


def load_config(config_path: Optional[Path] = None) -> AppConfig:
    """Load configuration from file."""
    if config_path is None:
        config_path = Path("config.yaml")
    return AppConfig.load(config_path)


def save_config(config: AppConfig, config_path: Optional[Path] = None) -> None:
    """Save configuration to file."""
    if config_path is None:
        config_path = Path("config.yaml")
    config.save(config_path)