"""Tests for asset inventory parser."""

import csv
import json
import os
import tempfile
from io import StringIO
from pathlib import Path

import pytest

from src.adapters.asset_parser import AssetParser
from src.models.asset import AssetInventory


class TestAssetParser:
    """Test suite for AssetParser."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for test files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    @pytest.fixture
    def parser(self):
        """Create AssetParser instance."""
        return AssetParser()

    def test_parse_json_flat(self, parser, temp_dir):
        """Test parsing flat JSON structure."""
        data = [
            {"asset_id": "SRV-001", "subsystem": "HIS门诊", "deployment_location": "1号楼", "business_weight": 0.9},
            {"asset_id": "SRV-002", "subsystem": "LIS", "deployment_location": "2号楼", "business_weight": 0.8},
        ]
        file_path = os.path.join(temp_dir, "assets.json")
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f)

        result = parser.parse(file_path)

        assert len(result) == 2
        assert result.assets[0].asset_id == "SRV-001"
        assert result.assets[0].subsystem == "HIS门诊"
        assert result.assets[0].business_weight == 0.9

    def test_parse_json_nested(self, parser, temp_dir):
        """Test parsing nested JSON structure."""
        data = {
            "assets": [
                {"asset_id": "SRV-001", "subsystem": "HIS门诊", "business_weight": 0.9},
                {"asset_id": "SRV-002", "subsystem": "PACS", "business_weight": 0.7},
            ]
        }
        file_path = os.path.join(temp_dir, "assets_nested.json")
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f)

        result = parser.parse(file_path)

        assert len(result) == 2
        assert result.assets[0].subsystem == "HIS门诊"

    def test_parse_json_inventory_key(self, parser, temp_dir):
        """Test parsing JSON with 'inventory' key."""
        data = {
            "inventory": [
                {"asset_id": "SRV-001", "subsystem": "HIS门诊", "business_weight": 0.9},
            ]
        }
        file_path = os.path.join(temp_dir, "assets_inventory.json")
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f)

        result = parser.parse(file_path)

        assert len(result) == 1

    def test_parse_csv(self, parser, temp_dir):
        """Test parsing CSV format."""
        csv_content = """asset_id,subsystem,deployment_location,business_weight
SRV-001,HIS门诊,1号楼,0.9
SRV-002,LIS,2号楼,0.8
SRV-003,PACS,3号楼,0.7
"""
        file_path = os.path.join(temp_dir, "assets.csv")
        with open(file_path, "w", encoding="utf-8-sig") as f:
            f.write(csv_content)

        result = parser.parse(file_path)

        assert len(result) == 3
        assert result.assets[0].asset_id == "SRV-001"
        assert result.assets[0].subsystem == "HIS门诊"
        assert result.assets[0].business_weight == 0.9

    def test_parse_csv_chinese_headers(self, parser, temp_dir):
        """Test parsing CSV with Chinese column names."""
        csv_content = """资产ID,子系统,部署位置,业务权重
SRV-001,HIS门诊,1号楼,0.9
SRV-002,LIS,2号楼,0.8
"""
        file_path = os.path.join(temp_dir, "assets_cn.csv")
        with open(file_path, "w", encoding="utf-8-sig") as f:
            f.write(csv_content)

        result = parser.parse(file_path)

        assert len(result) == 2
        assert result.assets[0].asset_id == "SRV-001"
        assert result.assets[0].subsystem == "HIS门诊"

    def test_parse_excel(self, parser, temp_dir):
        """Test parsing Excel format."""
        try:
            import openpyxl
        except ImportError:
            pytest.skip("openpyxl not installed")

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Assets"

        # Write headers
        headers = ["asset_id", "subsystem", "deployment_location", "business_weight"]
        for col, header in enumerate(headers, 1):
            ws.cell(row=1, column=col, value=header)

        # Write data rows
        data = [
            ["SRV-001", "HIS门诊", "1号楼", 0.9],
            ["SRV-002", "LIS", "2号楼", 0.8],
        ]
        for row_idx, row_data in enumerate(data, 2):
            for col_idx, value in enumerate(row_data, 1):
                ws.cell(row=row_idx, column=col_idx, value=value)

        file_path = os.path.join(temp_dir, "assets.xlsx")
        wb.save(file_path)
        wb.close()

        result = parser.parse(file_path)

        assert len(result) == 2
        assert result.assets[0].asset_id == "SRV-001"
        assert result.assets[0].subsystem == "HIS门诊"

    def test_parse_file_not_found(self, parser):
        """Test parsing non-existent file raises error."""
        with pytest.raises(FileNotFoundError):
            parser.parse("/nonexistent/path/assets.json")

    def test_parse_unsupported_format(self, parser, temp_dir):
        """Test parsing unsupported format raises error."""
        file_path = os.path.join(temp_dir, "assets.txt")
        with open(file_path, "w") as f:
            f.write("some content")

        with pytest.raises(ValueError, match="Unknown file format"):
            parser.parse(file_path)

    def test_parse_empty_json_array(self, parser, temp_dir):
        """Test parsing empty JSON array."""
        file_path = os.path.join(temp_dir, "empty.json")
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump([], f)

        result = parser.parse(file_path)

        assert len(result) == 0

    def test_parse_with_field_mapping(self, temp_dir):
        """Test parsing with custom field mapping."""
        custom_mapping = {
            "编号": "asset_id",
            "系统": "subsystem",
            "权重": "business_weight",
        }
        parser = AssetParser(field_mapping=custom_mapping)

        csv_content = """编号,系统,权重
SRV-001,HIS门诊,0.9
"""
        file_path = os.path.join(temp_dir, "assets_custom.csv")
        with open(file_path, "w", encoding="utf-8-sig") as f:
            f.write(csv_content)

        result = parser.parse(file_path)

        assert len(result) == 1
        assert result.assets[0].asset_id == "SRV-001"

    def test_generate_csv_template(self, parser):
        """Test CSV template generation."""
        template = parser.generate_csv_template()

        reader = csv.DictReader(StringIO(template))
        rows = list(reader)

        assert len(rows) == 2  # Header + 1 example
        assert "asset_id" in rows[0]
        assert "subsystem" in rows[0]
        assert "business_weight" in rows[0]

    def test_validate_inventory_empty(self, parser):
        """Test validation of empty inventory."""
        inventory = AssetInventory(assets=[])
        issues = parser.validate_inventory(inventory)

        assert "Inventory is empty" in issues

    def test_validate_inventory_duplicates(self, parser):
        """Test validation detects duplicate asset IDs."""
        from src.models.asset import AssetInput

        assets = [
            AssetInput(asset_id="SRV-001", subsystem="HIS", business_weight=0.9),
            AssetInput(asset_id="SRV-001", subsystem="LIS", business_weight=0.8),  # Duplicate
        ]
        inventory = AssetInventory(assets=assets)
        issues = parser.validate_inventory(inventory)

        assert any("Duplicate asset IDs" in issue for issue in issues)

    def test_validate_inventory_zero_weight(self, parser):
        """Test validation warns about zero business weight."""
        from src.models.asset import AssetInput

        assets = [
            AssetInput(asset_id="SRV-001", subsystem="HIS", business_weight=0.0),
        ]
        inventory = AssetInventory(assets=assets)
        issues = parser.validate_inventory(inventory)

        assert any("zero business weight" in issue for issue in issues)

    def test_validate_inventory_ok(self, parser):
        """Test validation passes for valid inventory."""
        from src.models.asset import AssetInput

        assets = [
            AssetInput(asset_id="SRV-001", subsystem="HIS", business_weight=0.9),
            AssetInput(asset_id="SRV-002", subsystem="LIS", business_weight=0.8),
        ]
        inventory = AssetInventory(assets=assets)
        issues = parser.validate_inventory(inventory)

        # Should have no critical issues
        assert not any("Duplicate" in issue for issue in issues)
        assert not any("empty subsystem" in issue for issue in issues)

    def test_business_weight_percentage_string(self, parser, temp_dir):
        """Test parsing business weight from percentage string."""
        csv_content = """asset_id,subsystem,business_weight
SRV-001,HIS门诊,85%
SRV-002,LIS,70%
"""
        file_path = os.path.join(temp_dir, "assets_pct.csv")
        with open(file_path, "w", encoding="utf-8-sig") as f:
            f.write(csv_content)

        result = parser.parse(file_path)

        assert result.assets[0].business_weight == 0.85
        assert result.assets[1].business_weight == 0.70