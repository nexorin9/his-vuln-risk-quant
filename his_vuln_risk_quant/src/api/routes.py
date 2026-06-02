"""API routes for HIS Vuln Risk Quant."""

import os
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from his_vuln_risk_quant.src.models.cve import CVEInput, CVEList
from his_vuln_risk_quant.src.models.asset import AssetInput, AssetInventory
from his_vuln_risk_quant.src.engine.risk_quantifier import RiskQuantifier
from his_vuln_risk_quant.src.engine.compliance_doc import ComplianceDocGenerator

router = APIRouter(tags=["health"])


class QuantifyRequest(BaseModel):
    """Request body for /quantify endpoint."""
    cves: list[CVEInput] = Field(..., description="List of CVE inputs")
    assets: list[AssetInput] = Field(..., description="List of asset inputs")
    use_compliance_doc: bool = Field(default=True, description="Generate compliance document")


class QuantifyResponse(BaseModel):
    """Response body for /quantify endpoint."""
    report_id: Optional[int] = Field(None, description="Report ID if saved to database")
    matrix: list[dict] = Field(..., description="Risk matrix entries")
    total_cves: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    avg_exposure_days: float
    compliance_doc: Optional[str] = Field(None, description="Markdown compliance document")


class ReportSummary(BaseModel):
    """Summary of a historical report."""
    report_id: int
    created_at: str
    cve_count: int
    subsystem_count: int
    avg_risk_score: float


class HealthResponse(BaseModel):
    status: str


class ReadyResponse(BaseModel):
    status: str
    config_file: bool = False
    data_dir: bool = False
    database: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health check",
    description="Returns OK if the service is running.",
)
async def health() -> HealthResponse:
    return HealthResponse(status="ok")


@router.get(
    "/ready",
    response_model=ReadyResponse,
    summary="Readiness check",
    description=(
        "Checks config.yaml existence, data directory, and SQLite connectivity. "
        "Task 23 (db.py) must be executed for full database checks."
    ),
)
async def ready() -> ReadyResponse:
    # routes.py is at his_vuln_risk_quant/src/api/routes.py
    # project_root = his-vuln-risk-quant/ (4 levels up)
    project_root = Path(__file__).parent.parent.parent.parent
    config_path = project_root / "config.yaml"
    data_dir = project_root / "data"
    db_path = project_root / "data" / "vuln_quant.db"

    checks: dict[str, Any] = {}

    # Config file check
    config_ok = config_path.exists()
    checks["config_file"] = "found" if config_ok else "missing"
    if not config_ok:
        checks["config_file"] = f"missing (expected at {config_path})"

    # Data directory check
    data_dir_ok = data_dir.exists() and data_dir.is_dir()
    checks["data_dir"] = "found" if data_dir_ok else "missing"
    if not data_dir_ok:
        try:
            data_dir.mkdir(exist_ok=True)
            data_dir_ok = True
            checks["data_dir"] = "created on demand"
        except Exception as e:
            checks["data_dir"] = f"error: {e}"

    # SQLite check (requires task 23 - db.py)
    try:
        import his_vuln_risk_quant.src.db as db_module

        _ = db_module.get_db()
        db_ok = True
    except ImportError:
        db_ok = False
        checks["database"] = "not yet initialized (task 23 pending)"
    except Exception as e:
        db_ok = False
        checks["database"] = f"error: {e}"

    all_ok = config_ok and data_dir_ok and db_ok
    return ReadyResponse(
        status="ready" if all_ok else "degraded",
        config_file=config_ok,
        data_dir=data_dir_ok,
        database=db_ok,
        details=checks,
    )


@router.post(
    "/quantify",
    response_model=QuantifyResponse,
    summary="Quantify vulnerability risk",
    description="Input CVE list + asset inventory, output quantitative risk matrix and compliance document",
    tags=["risk"]
)
async def quantify(request: QuantifyRequest) -> QuantifyResponse:
    """Quantify vulnerability risk from CVE list and asset inventory.

    Args:
        request: Contains cves list and assets list

    Returns:
        Risk matrix with aggregate scores and optional compliance document
    """
    try:
        # Convert to internal models
        cve_list = CVEList(cves=request.cves)
        asset_inventory = AssetInventory(assets=request.assets)

        # Run risk quantification
        quantifier = RiskQuantifier()
        result = quantifier.quantify(cve_list, asset_inventory)

        # Build matrix as list of dicts for JSON serialization
        matrix = []
        for entry in result.matrix:
            matrix.append({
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
            })

        response = QuantifyResponse(
            report_id=None,
            matrix=matrix,
            total_cves=result.total_cves,
            high_risk_count=result.high_risk_count,
            medium_risk_count=result.medium_risk_count,
            low_risk_count=result.low_risk_count,
            avg_exposure_days=result.avg_exposure_days,
            compliance_doc=None
        )

        # Generate compliance document if requested
        if request.use_compliance_doc:
            try:
                doc_generator = ComplianceDocGenerator()
                from his_vuln_risk_quant.src.models.risk import RiskMatrixEntry, PatchPlan
                # Convert back to RiskMatrixEntry for doc generator
                entries = []
                for entry_dict in matrix:
                    # Reconstruct published_date if it was a string
                    pub_date = entry_dict.get("published_date")
                    if isinstance(pub_date, str):
                        try:
                            pub_date = datetime.fromisoformat(pub_date.replace("Z", "+00:00"))
                        except (ValueError, AttributeError):
                            pub_date = None
                    entry = RiskMatrixEntry(
                        cve_id=entry_dict["cve_id"],
                        cvss_base_score=entry_dict["cvss_base_score"],
                        severity=entry_dict["severity"],
                        affected_component=entry_dict.get("affected_component"),
                        published_date=pub_date,
                        description=entry_dict.get("description"),
                        subsystem_risks=entry_dict["subsystem_risks"],
                        aggregate_risk_score=entry_dict["aggregate_risk_score"],
                        priority_rank=entry_dict["priority_rank"],
                        patch_urgency=entry_dict["patch_urgency"],
                        exposure_days=entry_dict.get("exposure_days", 0),
                        cvss_vector=entry_dict.get("cvss_vector")
                    )
                    entries.append(entry)

                compliance_doc = doc_generator.generate(entries)
                response.compliance_doc = compliance_doc
            except Exception as e:
                # Don't fail the whole request if compliance doc generation fails
                response.compliance_doc = f"[合规文档生成失败: {str(e)}]"

        # Try to save to database if db is available
        try:
            project_root = Path(__file__).parent.parent.parent.parent
            db_path = project_root / "data" / "vuln_quant.db"
            if db_path.exists():
                from his_vuln_risk_quant.src.report.json_exporter import JsonExporter
                exporter = JsonExporter(db_path=str(db_path))
                report_id = exporter.save_to_db(result)
                response.report_id = report_id
        except Exception:
            pass  # Database save is optional

        return response

    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get(
    "/report/{report_id}",
    summary="Get historical report",
    description="Retrieve a historical report by ID",
    tags=["reports"]
)
async def get_report(report_id: int):
    """Get a historical report by ID.

    Args:
        report_id: ID of the report to retrieve

    Returns:
        Report JSON content
    """
    try:
        project_root = Path(__file__).parent.parent.parent.parent
        db_path = project_root / "data" / "vuln_quant.db"

        if not db_path.exists():
            raise HTTPException(status_code=404, detail="Database not found")

        from src.report.json_exporter import JsonExporter
        exporter = JsonExporter(db_path=str(db_path))
        report_data = exporter.load_from_db(report_id)
        return report_data

    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/reports",
    summary="List historical reports",
    description="List all historical reports with pagination",
    tags=["reports"]
)
async def list_reports(limit: int = 20, offset: int = 0):
    """List all historical reports with pagination.

    Args:
        limit: Maximum number of reports to return (default 20)
        offset: Number of reports to skip (default 0)

    Returns:
        List of report summaries
    """
    try:
        project_root = Path(__file__).parent.parent.parent.parent
        db_path = project_root / "data" / "vuln_quant.db"

        if not db_path.exists():
            return {"reports": [], "total": 0, "limit": limit, "offset": offset}

        import sqlite3
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Get total count
        cursor.execute("SELECT COUNT(*) as count FROM reports")
        total = cursor.fetchone()["count"]

        # Get paginated reports
        cursor.execute(
            "SELECT report_id, created_at, cve_count, subsystem_count, avg_risk_score FROM reports ORDER BY report_id DESC LIMIT ? OFFSET ?",
            (limit, offset)
        )
        rows = cursor.fetchall()
        conn.close()

        reports = [
            {
                "report_id": row["report_id"],
                "created_at": row["created_at"],
                "cve_count": row["cve_count"],
                "subsystem_count": row["subsystem_count"],
                "avg_risk_score": row["avg_risk_score"]
            }
            for row in rows
        ]

        return {"reports": reports, "total": total, "limit": limit, "offset": offset}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


class MetricsResponse(BaseModel):
    """Response body for /metrics endpoint."""
    total_risk_score: float = Field(..., description="Sum of all risk scores")
    high_risk_count: int = Field(..., description="Number of high-risk CVEs (CVSS >= 7.0)")
    medium_risk_count: int = Field(..., description="Number of medium-risk CVEs (CVSS 4.0-6.9)")
    low_risk_count: int = Field(..., description="Number of low-risk CVEs (CVSS < 4.0)")
    avg_exposure_days: float = Field(..., description="Average exposure days of all CVEs")
    subsystem_count: int = Field(..., description="Number of subsystems affected")
    total_cves: int = Field(..., description="Total number of CVEs")


@router.get(
    "/metrics",
    response_model=MetricsResponse,
    summary="Get risk metrics summary",
    description="Returns aggregate risk statistics from the latest report or all stored reports",
    tags=["metrics"]
)
async def get_metrics():
    """Get risk metrics summary.

    Returns aggregated risk statistics from the most recent report,
    or aggregate statistics across all stored reports.

    Returns:
        Metrics summary including totals and counts by severity
    """
    try:
        project_root = Path(__file__).parent.parent.parent.parent
        db_path = project_root / "data" / "vuln_quant.db"

        if not db_path.exists():
            # Return empty metrics if no database
            return MetricsResponse(
                total_risk_score=0.0,
                high_risk_count=0,
                medium_risk_count=0,
                low_risk_count=0,
                avg_exposure_days=0.0,
                subsystem_count=0,
                total_cves=0
            )

        import sqlite3
        import json

        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Get the latest report
        cursor.execute(
            "SELECT json_content FROM reports ORDER BY report_id DESC LIMIT 1"
        )
        row = cursor.fetchone()

        if not row:
            conn.close()
            return MetricsResponse(
                total_risk_score=0.0,
                high_risk_count=0,
                medium_risk_count=0,
                low_risk_count=0,
                avg_exposure_days=0.0,
                subsystem_count=0,
                total_cves=0
            )

        report_data = json.loads(row["json_content"])
        conn.close()

        # Extract metrics from the report
        matrix = report_data.get("matrix", [])

        total_risk_score = 0.0
        high_risk_count = 0
        medium_risk_count = 0
        low_risk_count = 0
        total_exposure_days = 0.0
        subsystems = set()

        for entry in matrix:
            risk_score = entry.get("aggregate_risk_score", 0.0)
            cvss = entry.get("cvss_base_score", 0.0)
            exposure = entry.get("exposure_days", 0)
            subsys = entry.get("subsystem_risks", [])

            total_risk_score += risk_score

            # Count by severity (based on CVSS score)
            if cvss >= 7.0:
                high_risk_count += 1
            elif cvss >= 4.0:
                medium_risk_count += 1
            else:
                low_risk_count += 1

            total_exposure_days += exposure

            # Collect subsystems
            for sr in subsys:
                if isinstance(sr, dict):
                    subsystems.add(sr.get("subsystem", "unknown"))
                else:
                    subsystems.add(str(sr))

        total_cves = len(matrix)
        avg_exposure = total_exposure_days / total_cves if total_cves > 0 else 0.0

        return MetricsResponse(
            total_risk_score=round(total_risk_score, 2),
            high_risk_count=high_risk_count,
            medium_risk_count=medium_risk_count,
            low_risk_count=low_risk_count,
            avg_exposure_days=round(avg_exposure, 2),
            subsystem_count=len(subsystems),
            total_cves=total_cves
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


class SubsystemTrend(BaseModel):
    """Monthly trend for a single subsystem."""
    subsystem: str
    monthly_avg_risk: list[dict]


class TrendResponse(BaseModel):
    """Response body for /stats endpoint."""
    trends: list[SubsystemTrend]
    period_months: int
    overall_monthly_avg: list[dict]


@router.get(
    "/stats",
    response_model=TrendResponse,
    summary="Get historical risk trend statistics",
    description="Returns monthly risk trend data by subsystem over the specified period",
    tags=["metrics"]
)
async def get_stats(months: int = 6):
    """Get historical risk trend statistics.

    Args:
        months: Number of months to look back (default 6, max 24)

    Returns:
        Monthly risk trends broken down by subsystem
    """
    try:
        # Limit months to reasonable range
        months = max(1, min(24, months))

        project_root = Path(__file__).parent.parent.parent.parent
        db_path = project_root / "data" / "vuln_quant.db"

        if not db_path.exists():
            return TrendResponse(trends=[], period_months=months, overall_monthly_avg=[])

        import sqlite3
        import json
        from datetime import datetime, timedelta

        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Get reports from the last N months
        cutoff_date = (datetime.now() - timedelta(days=months * 31)).strftime("%Y-%m-%d")

        cursor.execute(
            """SELECT report_id, created_at, json_content FROM reports
               WHERE created_at >= ? ORDER BY created_at ASC""",
            (cutoff_date,)
        )
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            return TrendResponse(trends=[], period_months=months, overall_monthly_avg=[])

        # Build monthly aggregation
        # Structure: {month: {subsystem: [risk_scores]}}
        monthly_data: dict = {}
        subsystem_monthly: dict = {}

        for row in rows:
            created_at = row["created_at"]
            # Parse YYYY-MM-DD HH:MM:SS -> YYYY-MM
            if isinstance(created_at, str):
                month_key = created_at[:7]  # YYYY-MM
            else:
                month_key = str(created_at)[:7]

            if month_key not in monthly_data:
                monthly_data[month_key] = {"_all": []}
                subsystem_monthly[month_key] = {}

            try:
                report_data = json.loads(row["json_content"])
                matrix = report_data.get("matrix", [])

                for entry in matrix:
                    risk_score = entry.get("aggregate_risk_score", 0.0)
                    monthly_data[month_key]["_all"].append(risk_score)

                    # Extract subsystem info
                    subsys_risks = entry.get("subsystem_risks", [])
                    for sr in subsys_risks:
                        if isinstance(sr, dict):
                            subsys_name = sr.get("subsystem", "unknown")
                            subsys_risk = sr.get("risk_score", risk_score)
                        else:
                            subsys_name = str(sr)
                            subsys_risk = risk_score

                        if subsys_name not in subsystem_monthly[month_key]:
                            subsystem_monthly[month_key][subsys_name] = []
                        subsystem_monthly[month_key][subsys_name].append(subsys_risk)
            except (json.JSONDecodeError, KeyError):
                continue

        # Calculate monthly averages
        all_months = sorted(monthly_data.keys())

        # Build subsystem trends
        all_subsystems = set()
        for month_data in subsystem_monthly.values():
            all_subsystems.update(month_data.keys())

        trends = []
        for subsystem in sorted(all_subsystems):
            monthly_avg_risk = []
            for month in all_months:
                scores = subsystem_monthly.get(month, {}).get(subsystem, [])
                avg = sum(scores) / len(scores) if scores else 0.0
                monthly_avg_risk.append({"month": month, "avg_risk_score": round(avg, 2)})
            trends.append(SubsystemTrend(subsystem=subsystem, monthly_avg_risk=monthly_avg_risk))

        # Build overall monthly average
        overall_monthly_avg = []
        for month in all_months:
            scores = monthly_data[month]["_all"]
            avg = sum(scores) / len(scores) if scores else 0.0
            overall_monthly_avg.append({"month": month, "avg_risk_score": round(avg, 2)})

        return TrendResponse(
            trends=trends,
            period_months=len(all_months),
            overall_monthly_avg=overall_monthly_avg
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
