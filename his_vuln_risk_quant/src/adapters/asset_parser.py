"""Asset inventory parser for JSON/CSV/Excel formats."""

import csv
import json
from io import StringIO
from pathlib import Path
from typing import Optional, Union

from ..models.asset import AssetInput, AssetInventory


class AssetParser:
    """Parser for hospital asset inventory in multiple formats.

    Supports:
    - JSON: Nested or flat structure
    - CSV: Standard tabular format with column mapping
    - Excel: .xlsx format with header row detection
    """

    def __init__(self, field_mapping: Optional[dict[str, str]] = None):
        """Initialize asset parser.

        Args:
            field_mapping: Optional custom column name mapping.
                E.g., {"子系统": "subsystem", "业务权重": "business_weight"}
        """
        self.field_mapping = field_mapping or {}

    def parse(self, file_path: Union[str, Path], format: Optional[str] = None) -> AssetInventory:
        """Parse asset inventory from file.

        Args:
            file_path: Path to the asset inventory file
            format: File format hint ('json', 'csv', or 'excel'). Auto-detected if None.

        Returns:
            AssetInventory object containing parsed assets

        Raises:
            FileNotFoundError: If file doesn't exist
            ValueError: If format not supported or parsing fails
        """
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(f"Asset file not found: {file_path}")

        # Auto-detect format from extension if not specified
        if format is None:
            suffix = file_path.suffix.lower()
            if suffix == ".json":
                format = "json"
            elif suffix in (".csv", ):
                format = "csv"
            elif suffix in (".xlsx", ".xls"):
                format = "excel"
            else:
                raise ValueError(f"Unknown file format: {suffix}")

        if format == "json":
            return self.parse_json(file_path)
        elif format == "csv":
            return self.parse_csv(file_path)
        elif format == "excel":
            return self.parse_excel(file_path)
        else:
            raise ValueError(f"Unsupported format: {format}")

    def parse_json(self, file_path: Union[str, Path]) -> AssetInventory:
        """Parse JSON format asset inventory.

        Supports both flat and nested JSON structures.

        Args:
            file_path: Path to JSON file

        Returns:
            AssetInventory object
        """
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # Handle nested structure (e.g., {"assets": [...]})
        if isinstance(data, dict) and "assets" in data:
            raw_assets = data["assets"]
        elif isinstance(data, dict) and "inventory" in data:
            raw_assets = data["inventory"]
        elif isinstance(data, list):
            raw_assets = data
        else:
            raw_assets = [data]

        assets = []
        errors = []

        for i, raw in enumerate(raw_assets):
            try:
                asset = self._map_and_validate(raw)
                assets.append(asset)
            except Exception as e:
                errors.append(f"Row {i+1}: {str(e)}")

        if errors and not assets:
            raise ValueError(f"Failed to parse any assets: {errors}")

        return AssetInventory(assets=assets)

    def parse_csv(self, file_path: Union[str, Path]) -> AssetInventory:
        """Parse CSV format asset inventory.

        Args:
            file_path: Path to CSV file

        Returns:
            AssetInventory object
        """
        with open(file_path, "r", encoding="utf-8-sig") as f:
            content = f.read()

        # Parse CSV content
        reader = csv.DictReader(StringIO(content))
        rows = list(reader)

        if not rows:
            return AssetInventory(assets=[])

        # Get column names and apply mapping
        fieldnames = list(rows[0].keys())
        mapped_fieldnames = self._apply_field_mapping(fieldnames)

        assets = []
        errors = []

        for i, row in enumerate(rows):
            try:
                # Map CSV columns to asset fields
                mapped_row = {}
                for orig_col, mapped_col in mapped_fieldnames.items():
                    if orig_col in row:
                        mapped_row[mapped_col] = row[orig_col]

                asset = self._map_and_validate(mapped_row)
                assets.append(asset)
            except Exception as e:
                errors.append(f"Row {i+2}: {str(e)}")  # +2 for header row

        if errors and not assets:
            raise ValueError(f"Failed to parse any assets: {errors}")

        return AssetInventory(assets=assets)

    def parse_excel(self, file_path: Union[str, Path]) -> AssetInventory:
        """Parse Excel format asset inventory.

        Args:
            file_path: Path to Excel file

        Returns:
            AssetInventory object
        """
        try:
            import openpyxl
        except ImportError:
            raise ImportError("openpyxl is required for Excel parsing. Install with: pip install openpyxl")

        wb = openpyxl.load_workbook(file_path, data_only=True)
        ws = wb.active

        # Get headers from first row
        headers = [cell.value for cell in ws[1]]
        if not headers or headers[0] is None:
            raise ValueError("Excel file must have headers in first row")

        # Apply field mapping
        mapped_headers = self._apply_field_mapping(headers)

        assets = []
        errors = []

        # Process data rows (starting from row 2)
        for row_idx, row in enumerate(ws.iter_rows(min_row=2, values_only=True), start=2):
            if not row or all(cell is None for cell in row):
                continue  # Skip empty rows

            try:
                # Build dict from headers and values
                row_dict = {}
                for i, value in enumerate(row):
                    if i < len(headers):
                        header = headers[i]
                        mapped_header = mapped_headers.get(header, header)
                        row_dict[mapped_header] = value

                asset = self._map_and_validate(row_dict)
                assets.append(asset)
            except Exception as e:
                errors.append(f"Row {row_idx}: {str(e)}")

        wb.close()

        if errors and not assets:
            raise ValueError(f"Failed to parse any assets: {errors}")

        return AssetInventory(assets=assets)

    def _apply_field_mapping(self, fieldnames: list[str]) -> dict[str, str]:
        """Apply field mapping to convert Chinese/external names to standard names.

        Args:
            fieldnames: List of original field/column names

        Returns:
            Dictionary mapping original names to standard names
        """
        # Default mappings for common variations
        default_mappings = {
            # Chinese column names
            "资产ID": "asset_id",
            "资产编号": "asset_id",
            "子系统": "subsystem",
            "系统名称": "subsystem",
            "业务系统": "subsystem",
            "部署位置": "deployment_location",
            "位置": "deployment_location",
            "机房": "deployment_location",
            "业务权重": "business_weight",
            "权重": "business_weight",
            "影响权重": "business_weight",
            # English variations
            "subsystem_name": "subsystem",
            "system_name": "subsystem",
            "location": "deployment_location",
            "weight": "business_weight",
            "impact_weight": "business_weight",
            "businessImpact": "business_weight",
        }

        # Apply custom mappings first, then defaults
        result = {}
        for name in fieldnames:
            if name in self.field_mapping:
                result[name] = self.field_mapping[name]
            elif name in default_mappings:
                result[name] = default_mappings[name]
            else:
                result[name] = name

        return result

    def _map_and_validate(self, raw: dict) -> AssetInput:
        """Map raw dict to AssetInput with validation.

        Args:
            raw: Raw dictionary with possibly non-standard field names

        Returns:
            Validated AssetInput object

        Raises:
            ValueError: If required fields are missing or invalid
        """
        # Extract and map fields
        asset_id = raw.get("asset_id") or raw.get("assetId") or raw.get("id")
        subsystem = raw.get("subsystem") or raw.get("system") or raw.get("name")
        deployment_location = raw.get("deployment_location") or raw.get("location")
        business_weight = raw.get("business_weight") or raw.get("weight") or raw.get("impact")

        # Validate required fields
        if not asset_id:
            raise ValueError(f"Missing required field: asset_id")
        if not subsystem:
            raise ValueError(f"Missing required field: subsystem")

        # Parse business_weight
        if isinstance(business_weight, str):
            if "%" in business_weight:
                business_weight = float(business_weight.replace("%", "")) / 100.0
            else:
                business_weight = float(business_weight)

        return AssetInput(
            asset_id=str(asset_id),
            subsystem=str(subsystem),
            deployment_location=str(deployment_location) if deployment_location else None,
            business_weight=float(business_weight) if business_weight is not None else 1.0,
        )

    def generate_csv_template(self) -> str:
        """Generate a CSV template for asset inventory.

        Returns:
            CSV string with headers and example row
        """
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["asset_id", "subsystem", "deployment_location", "business_weight"])
        writer.writerow(["SRV-HIS-001", "HIS门诊", "1号楼机房", "0.9"])
        writer.writerow(["SRV-LIS-001", "LIS", "2号楼机房", "0.8"])
        return output.getvalue()

    def validate_inventory(self, inventory: AssetInventory) -> list[str]:
        """Validate an asset inventory and return list of issues.

        Args:
            inventory: AssetInventory to validate

        Returns:
            List of validation warning strings (empty if all OK)
        """
        issues = []

        if not inventory.assets:
            issues.append("Inventory is empty")
            return issues

        # Check for duplicate asset IDs
        asset_ids = [a.asset_id for a in inventory.assets]
        duplicates = set([aid for aid in asset_ids if asset_ids.count(aid) > 1])
        if duplicates:
            issues.append(f"Duplicate asset IDs found: {duplicates}")

        # Check for empty subsystems
        for asset in inventory.assets:
            if not asset.subsystem or not asset.subsystem.strip():
                issues.append(f"Asset {asset.asset_id} has empty subsystem")

        # Check for zero business weight (might be intentional for inactive systems)
        zero_weight = [a.asset_id for a in inventory.assets if a.business_weight == 0.0]
        if zero_weight:
            issues.append(f"Assets with zero business weight: {zero_weight}")

        return issues