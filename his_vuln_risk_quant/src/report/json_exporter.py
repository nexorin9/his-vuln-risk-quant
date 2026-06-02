"""JSON report exporter."""

import json
from datetime import datetime
from typing import Optional

from his_vuln_risk_quant.src.models.risk import RiskMatrixEntry, RiskQuantificationResult


class JsonExporter:
    """Exports risk quantification results to JSON format."""

    def __init__(self, db_path: Optional[str] = None):
        """Initialize with optional SQLite database path for history storage.

        Args:
            db_path: Path to SQLite database for storing report history.
        """
        self.db_path = db_path
        self._ensure_db_schema()

    def _ensure_db_schema(self) -> None:
        """Create database schema if it doesn't exist."""
        if not self.db_path:
            return

        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                cve_count INTEGER,
                subsystem_count INTEGER,
                avg_risk_score REAL,
                json_content TEXT NOT NULL
            )
        """)
        conn.commit()
        conn.close()

    def _build_report_schema(self, result: RiskQuantificationResult) -> dict:
        """Build the JSON report structure.

        Returns:
            Dictionary following the predefined JSON Schema
        """
        # Get unique subsystems
        subsystems = set()
        for entry in result.matrix:
            subsystems.update(entry.subsystem_risks.keys())

        # Build per-subsystem summary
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

        # Top remediation suggestions
        top_remediations = []
        for entry in result.matrix[:5]:  # Top 5 highest risk
            top_remediations.append({
                "cve_id": entry.cve_id,
                "cvss_base_score": entry.cvss_base_score,
                "risk_score": entry.aggregate_risk_score,
                "patch_urgency": entry.patch_urgency,
                "affected_subsystems": list(entry.subsystem_risks.keys())
            })

        return {
            "report_metadata": {
                "generated_at": result.generated_at.isoformat() if isinstance(result.generated_at, datetime) else result.generated_at,
                "report_version": "1.0",
                "schema_version": "1.0"
            },
            "summary": {
                "total_cves": result.total_cves,
                "high_risk_count": result.high_risk_count,
                "medium_risk_count": result.medium_risk_count,
                "low_risk_count": result.low_risk_count,
                "avg_exposure_days": result.avg_exposure_days,
                "total_subsystems": len(subsystems)
            },
            "subsystem_summary": subsystem_summary,
            "vulnerability_list": [
                {
                    "cve_id": entry.cve_id,
                    "cvss_base_score": entry.cvss_base_score,
                    "severity": entry.severity,
                    "affected_component": entry.affected_component,
                    "description": entry.description,
                    "exposure_days": entry.exposure_days,
                    "aggregate_risk_score": entry.aggregate_risk_score,
                    "priority_rank": entry.priority_rank,
                    "patch_urgency": entry.patch_urgency,
                    "subsystem_risks": entry.subsystem_risks,
                    "cvss_vector": entry.cvss_vector,
                    "published_date": entry.published_date.isoformat() if entry.published_date and isinstance(entry.published_date, datetime) else entry.published_date
                }
                for entry in result.matrix
            ],
            "top_remediation_suggestions": top_remediations
        }

    def export(self, result: RiskQuantificationResult) -> str:
        """Export quantification result to JSON string.

        Args:
            result: RiskQuantificationResult to export

        Returns:
            JSON string representation
        """
        schema = self._build_report_schema(result)
        return json.dumps(schema, ensure_ascii=False, indent=2)

    def save_to_db(self, result: RiskQuantificationResult) -> int:
        """Save report to SQLite database and return report ID.

        Args:
            result: RiskQuantificationResult to save

        Returns:
            report_id (integer) of the saved report
        """
        if not self.db_path:
            raise ValueError("Database path not configured")

        import sqlite3
        schema = self._build_report_schema(result)

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO reports (cve_count, subsystem_count, avg_risk_score, json_content)
            VALUES (?, ?, ?, ?)
            """,
            (
                result.total_cves,
                len(schema["subsystem_summary"]),
                schema["summary"]["avg_exposure_days"],
                json.dumps(schema, ensure_ascii=False)
            )
        )
        report_id = cursor.lastrowid
        conn.commit()
        conn.close()

        return report_id

    def load_from_db(self, report_id: int) -> dict:
        """Load report from SQLite database by ID.

        Args:
            report_id: ID of the report to load

        Returns:
            Dictionary containing the report JSON content
        """
        if not self.db_path:
            raise ValueError("Database path not configured")

        import sqlite3
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM reports WHERE report_id = ?", (report_id,))
        row = cursor.fetchone()
        conn.close()

        if not row:
            raise ValueError(f"Report {report_id} not found")

        return json.loads(row["json_content"])