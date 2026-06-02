"""CNNVD (China National Vulnerability Database) API adapter with CSV cache fallback.

CNNVD API: https://www.cnnvd.org.cn/home/apiInput
Note: CNNVD API requires registration and API key. This adapter supports both
API fetching and local CSV cache fallback for environments without API access.
"""

import csv
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

from ..models.cve import CVEInput, CVERecord


class CNNVDAdapter:
    """Adapter for fetching CVE data from CNNVD API with local CSV cache fallback.

    API Docs: https://www.cnnvd.org.cn/home/apiInput
    Note: CNNVD provides Chinese-language vulnerability data and mappings to CVE IDs.
    """

    BASE_URL = "https://www.cnnvd.org.cn/home/apiInput"

    def __init__(
        self,
        api_key: Optional[str] = None,
        cache_dir: str = "data",
        request_delay: float = 2.0,
        timeout: float = 30.0,
    ):
        """Initialize CNNVD adapter.

        Args:
            api_key: CNNVD API key (required for API access)
            cache_dir: Directory for CSV cache files
            request_delay: Delay between API requests in seconds (for rate limiting)
            timeout: HTTP request timeout in seconds
        """
        self.api_key = api_key
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_path = self.cache_dir / "cnnvd_cache.csv"
        self.request_delay = request_delay
        self.timeout = timeout

    def fetch_cve(self, cve_ids: list[str]) -> list[CVERecord]:
        """Fetch CVE records by ID list from CNNVD API or local cache.

        Args:
            cve_ids: List of CVE identifiers (e.g., ["CVE-2024-12345", "CVE-2024-67890"])

        Returns:
            List of CVERecord objects with enriched data
        """
        if not cve_ids:
            return []

        results: list[CVERecord] = []
        cached_ids: set[str] = set()
        uncached_ids: list[str] = []

        # Check cache first
        cache_records = self._read_cache()
        for cve_id in cve_ids:
            if cve_id in cache_records:
                cached_ids.add(cve_id)
                results.append(cache_records[cve_id])
            else:
                uncached_ids.append(cve_id)

        # Fetch uncached CVEs from API if key is available
        if uncached_ids:
            if self.api_key:
                api_results = self._fetch_from_api(uncached_ids)
                results.extend(api_results)
                # Update cache with new records
                self._write_cache(api_results)
            else:
                # No API key - return cached results only with warning
                import sys

                print(
                    "WARNING: CNNVD API key not set. Returning cached results only.",
                    file=sys.stderr,
                )

        return results

    def _fetch_from_api(self, cve_ids: list[str]) -> list[CVERecord]:
        """Fetch CVE records directly from CNNVD API.

        Args:
            cve_ids: List of CVE identifiers to fetch

        Returns:
            List of CVERecord objects
        """
        results: list[CVERecord] = []

        # CNNVD API typically processes one CVE at a time or small batches
        for cve_id in cve_ids:
            try:
                record = self._fetch_single(cve_id)
                if record:
                    results.append(record)
            except Exception as e:
                import sys

                print(f"WARNING: CNNVD API fetch failed for {cve_id}: {e}", file=sys.stderr)

            # Rate limiting delay between requests
            if cve_ids.index(cve_id) < len(cve_ids) - 1:
                import time

                time.sleep(self.request_delay)

        return results

    def _fetch_single(self, cve_id: str) -> Optional[CVERecord]:
        """Fetch a single CVE from CNNVD API.

        Args:
            cve_id: CVE identifier

        Returns:
            CVERecord object or None if not found
        """
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        data = {"cveId": cve_id}
        if self.api_key:
            data["apiKey"] = self.api_key

        with httpx.Client(timeout=self.timeout) as client:
            response = client.post(self.BASE_URL, headers=headers, data=data)
            response.raise_for_status()
            result = response.json()

        # Parse CNNVD response structure
        # CNNVD returns data in a nested structure with vulnerability info
        if not result or result.get("code") != "200":
            return None

        data_obj = result.get("data", {})
        if not data_obj:
            return None

        # Extract CVSS score (CNNVD uses Chinese CVSS or maps to NVD CVSS)
        cvss_base_score = 0.0
        cvss_vector = None

        # CNNVD may provide cvssScore or map to NVD's CVSS
        cn_cvss = data_obj.get("cvssScore", "")
        if cn_cvss:
            try:
                cvss_base_score = float(cn_cvss)
            except (ValueError, TypeError):
                pass

        # Chinese severity description
        severity_cn = data_obj.get("severity", "")

        # CVE mapping
        cnnvd_id = data_obj.get("cnnvdId", "")
        cve_id_mapping = data_obj.get("cveId", cve_id)

        # Description (may be Chinese)
        description = data_obj.get("description", "")

        # Published date
        published_date_str = data_obj.get("publishedTime", "")
        published_date = None
        if published_date_str:
            try:
                published_date = datetime.fromisoformat(published_date_str.replace("Z", "+00:00"))
            except Exception:
                pass

        # Affected component
        affected_component = data_obj.get("vulnerableProduct", "")

        # Map CNNVD severity to standard severity
        severity = "UNKNOWN"
        if severity_cn:
            severity_map = {"超危": "HIGH", "高危": "HIGH", "中危": "MEDIUM", "低危": "LOW"}
            severity = severity_map.get(severity_cn, "UNKNOWN")
            # Also use CVSS score for severity if available
            if cvss_base_score >= 7.0:
                severity = "HIGH"
            elif cvss_base_score >= 4.0:
                severity = "MEDIUM"
            else:
                severity = "LOW"

        return CVERecord(
            cve_id=cve_id_mapping,
            cvss_base_score=cvss_base_score,
            cvss_vector=cvss_vector,
            published_date=published_date,
            affected_component=affected_component,
            description=description,
        )

    def _read_cache(self) -> dict[str, CVERecord]:
        """Read CVE records from local CSV cache.

        Returns:
            Dictionary mapping CVE ID to CVERecord
        """
        cache_records: dict[str, CVERecord] = {}
        if not self.cache_path.exists():
            return cache_records

        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    try:
                        published_date = None
                        if row.get("published_date"):
                            try:
                                published_date = datetime.fromisoformat(row["published_date"])
                            except Exception:
                                pass

                        cache_records[row["cve_id"]] = CVERecord(
                            cve_id=row["cve_id"],
                            cvss_base_score=float(row.get("cvss_base_score", 0.0)),
                            cvss_vector=row.get("cvss_vector") or None,
                            published_date=published_date,
                            affected_component=row.get("affected_component") or None,
                            description=row.get("description") or None,
                        )
                    except Exception:
                        # Skip malformed rows
                        continue
        except Exception:
            # Cache read failed, return empty
            pass

        return cache_records

    def _write_cache(self, records: list[CVERecord]) -> None:
        """Write CVE records to local CSV cache.

        Args:
            records: List of CVERecord objects to cache
        """
        if not records:
            return

        existing = self._read_cache()
        for record in records:
            existing[record.cve_id] = record

        try:
            with open(self.cache_path, "w", encoding="utf-8", newline="") as f:
                fieldnames = [
                    "cve_id",
                    "cvss_base_score",
                    "cvss_vector",
                    "published_date",
                    "affected_component",
                    "description",
                ]
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for record in existing.values():
                    writer.writerow({
                        "cve_id": record.cve_id,
                        "cvss_base_score": record.cvss_base_score,
                        "cvss_vector": record.cvss_vector or "",
                        "published_date": (
                            record.published_date.isoformat() if record.published_date else ""
                        ),
                        "affected_component": record.affected_component or "",
                        "description": record.description or "",
                    })
        except Exception as e:
            import sys

            print(f"WARNING: Failed to write CNNVD cache: {e}", file=sys.stderr)