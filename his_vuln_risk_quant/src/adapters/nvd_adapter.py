"""NVD (National Vulnerability Database) API adapter with CSV cache fallback."""

import csv
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

from ..models.cve import CVEInput, CVERecord


class NVDAdapter:
    """Adapter for fetching CVE data from NVD API with local CSV cache fallback.

    API Docs: https://nvd.nist.gov/developers/vulnerabilities
    Rate Limit: Standard NVD API allows 50 requests per 30 seconds (2-second delay between requests)
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(
        self,
        api_key: Optional[str] = None,
        cache_dir: str = "data",
        request_delay: float = 2.0,
        timeout: float = 30.0,
    ):
        """Initialize NVD adapter.

        Args:
            api_key: NVD API key for faster rate limits (optional)
            cache_dir: Directory for CSV cache files
            request_delay: Delay between API requests in seconds (for rate limiting)
            timeout: HTTP request timeout in seconds
        """
        self.api_key = api_key
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_path = self.cache_dir / "nvd_cache.csv"
        self.request_delay = request_delay
        self.timeout = timeout

    def fetch_cve(self, cve_ids: list[str]) -> list[CVERecord]:
        """Fetch CVE records by ID list from NVD API or local cache.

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

        # Fetch uncached CVEs from API
        if uncached_ids:
            api_results = self._fetch_from_api(uncached_ids)
            results.extend(api_results)
            # Update cache with new records
            self._write_cache(api_results)

        return results

    def _fetch_from_api(self, cve_ids: list[str]) -> list[CVERecord]:
        """Fetch CVE records directly from NVD API.

        Args:
            cve_ids: List of CVE identifiers to fetch

        Returns:
            List of CVERecord objects
        """
        results: list[CVERecord] = []

        # Process in batches of 100 (NVD API limit per request)
        batch_size = 100
        for i in range(0, len(cve_ids), batch_size):
            batch = cve_ids[i : i + batch_size]
            try:
                batch_results = self._fetch_batch(batch)
                results.extend(batch_results)
            except Exception as e:
                # API failed, return empty list with warning
                import sys

                print(f"WARNING: NVD API fetch failed for batch: {e}", file=sys.stderr)
                # Return empty for this batch (fallback behavior)

            # Rate limiting delay between batches
            if i + batch_size < len(cve_ids):
                import time

                time.sleep(self.request_delay)

        return results

    def _fetch_batch(self, cve_ids: list[str]) -> list[CVERecord]:
        """Fetch a batch of CVEs from NVD API.

        Args:
            cve_ids: List of CVE identifiers (max 100)

        Returns:
            List of CVERecord objects
        """
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        params = {"cveId": cve_ids}

        with httpx.Client(timeout=self.timeout) as client:
            response = client.get(self.BASE_URL, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

        results: list[CVERecord] = []
        for item in data.get("vulnerabilities", []):
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id", "")

            # Extract CVSS v3.1 metrics
            metrics = cve_data.get("metrics", {})
            cvss_v31 = metrics.get("cvssMetricV31", [])
            cvss_v30 = metrics.get("cvssMetricV30", [])
            cvss_v2 = metrics.get("cvssMetricV2", [])

            cvss_data = None
            cvss_vector = None
            cvss_base_score = 0.0

            if cvss_v31:
                cvss_data = cvss_v31[0].get("cvssData", {})
                cvss_base_score = cvss_data.get("baseScore", 0.0)
                cvss_vector = cvss_data.get("vectorString", "")
            elif cvss_v30:
                cvss_data = cvss_v30[0].get("cvssData", {})
                cvss_base_score = cvss_data.get("baseScore", 0.0)
                cvss_vector = cvss_data.get("vectorString", "")
            elif cvss_v2:
                cvss_data = cvss_v2[0].get("cvssData", {})
                cvss_base_score = cvss_data.get("baseScore", 0.0)
                cvss_vector = cvss_data.get("vectorString", "")

            # Extract description (English)
            descriptions = cve_data.get("descriptions", [])
            description = None
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break

            # Extract published date
            published_date_str = cve_data.get("published", "")
            published_date = None
            if published_date_str:
                try:
                    published_date = datetime.fromisoformat(
                        published_date_str.replace("Z", "+00:00")
                    )
                except Exception:
                    pass

            # Extract affected configurations
            configurations = cve_data.get("configurations", [])
            affected_components = []
            for config in configurations:
                for node in config.get("nodes", []):
                    for cpe in node.get("cpeMatch", []):
                        affected_components.append(cpe.get("criteria", ""))

            affected_component = "; ".join(affected_components[:3]) if affected_components else None

            results.append(
                CVERecord(
                    cve_id=cve_id,
                    cvss_base_score=cvss_base_score,
                    cvss_vector=cvss_vector,
                    published_date=published_date,
                    affected_component=affected_component,
                    description=description,
                )
            )

        return results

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

            print(f"WARNING: Failed to write NVD cache: {e}", file=sys.stderr)