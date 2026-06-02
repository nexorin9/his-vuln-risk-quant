"""Tests for CLI tool."""

import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

# Setup paths
PACKAGE_ROOT = Path(__file__).parent.parent / "his_vuln_risk_quant"
sys.path.insert(0, str(PACKAGE_ROOT))
sys.path.insert(0, str(PACKAGE_ROOT.parent))


class TestLoadFunctions:
    """Test data loading functions."""

    def test_load_cve_list_from_dict(self, tmp_path):
        """Test loading CVE list from dict format."""
        cve_data = {
            "cves": [
                {
                    "cve_id": "CVE-2021-44228",
                    "cvss_base_score": 10.0,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "published_date": "2021-12-10T00:00:00Z",
                    "affected_component": "log4j",
                    "description": "Log4Shell vulnerability"
                }
            ]
        }
        cve_file = tmp_path / "cves.json"
        cve_file.write_text(json.dumps(cve_data))

        from his_vuln_risk_quant.src.cli import load_cve_list
        result = load_cve_list(str(cve_file))

        assert result.cves[0].cve_id == "CVE-2021-44228"
        assert result.cves[0].cvss_base_score == 10.0

    def test_load_cve_list_from_list(self, tmp_path):
        """Test loading CVE list from list format."""
        cve_data = [
            {
                "cve_id": "CVE-2021-44228",
                "cvss_base_score": 10.0,
                "affected_component": "log4j"
            }
        ]
        cve_file = tmp_path / "cves.json"
        cve_file.write_text(json.dumps(cve_data))

        from his_vuln_risk_quant.src.cli import load_cve_list
        result = load_cve_list(str(cve_file))

        assert len(result.cves) == 1

    def test_load_asset_inventory(self, tmp_path):
        """Test loading asset inventory."""
        asset_data = {
            "assets": [
                {
                    "subsystem": "HIS门诊",
                    "deployment_location": "服务器1",
                    "business_weight": 0.9,
                    "asset_id": "ASSET-001"
                }
            ]
        }
        asset_file = tmp_path / "assets.json"
        asset_file.write_text(json.dumps(asset_data))

        from his_vuln_risk_quant.src.cli import load_asset_inventory
        result = load_asset_inventory(str(asset_file))

        assert result.assets[0].subsystem == "HIS门诊"
        assert result.assets[0].business_weight == 0.9

    def test_invalid_cve_format(self, tmp_path):
        """Test error handling for invalid CVE format."""
        cve_file = tmp_path / "cves.json"
        cve_file.write_text('{"invalid": "format"}')

        from his_vuln_risk_quant.src.cli import load_cve_list
        with pytest.raises(ValueError, match="Invalid CVE JSON format"):
            load_cve_list(str(cve_file))


class TestRiskLevelColor:
    """Test risk level color function."""

    def test_high_risk(self):
        """Test high risk color."""
        from his_vuln_risk_quant.src.cli import risk_level_color
        assert risk_level_color(7.5) == "bold red"

    def test_medium_risk(self):
        """Test medium risk color."""
        from his_vuln_risk_quant.src.cli import risk_level_color
        assert risk_level_color(5.0) == "bold yellow"

    def test_low_risk(self):
        """Test low risk color."""
        from his_vuln_risk_quant.src.cli import risk_level_color
        assert risk_level_color(3.0) == "bold green"


class TestQuantifyLogic:
    """Test quantify command logic."""

    def test_quantify_command_integration(self, tmp_path):
        """Test quantify command with real data flow."""
        from his_vuln_risk_quant.src.cli import load_cve_list, load_asset_inventory, RiskQuantifier

        # Create sample data
        cve_data = {
            "cves": [
                {
                    "cve_id": "CVE-2021-44228",
                    "cvss_base_score": 10.0,
                    "affected_component": "log4j",
                    "published_date": "2021-12-10T00:00:00Z",
                    "description": "Log4Shell vulnerability"
                }
            ]
        }
        asset_data = {
            "assets": [
                {
                    "subsystem": "HIS门诊",
                    "deployment_location": "服务器1",
                    "business_weight": 0.9,
                    "asset_id": "ASSET-001"
                }
            ]
        }
        cve_file = tmp_path / "cves.json"
        asset_file = tmp_path / "assets.json"
        cve_file.write_text(json.dumps(cve_data))
        asset_file.write_text(json.dumps(asset_data))

        # Load data
        cve_list = load_cve_list(str(cve_file))
        asset_inventory = load_asset_inventory(str(asset_file))

        # Quantify
        quantifier = RiskQuantifier()
        result = quantifier.quantify(cve_list, asset_inventory)

        # Verify
        assert result.total_cves == 1
        assert result.high_risk_count == 1
        assert len(result.matrix) == 1
        assert result.matrix[0].cve_id == "CVE-2021-44228"
        assert result.matrix[0].aggregate_risk_score > 0


class TestBatchLogic:
    """Test batch quantify logic."""

    def test_batch_quantify_logic(self, tmp_path):
        """Test batch quantify finds and processes JSON files."""
        from his_vuln_risk_quant.src.cli import load_cve_list, load_asset_inventory, RiskQuantifier, JsonExporter

        # Create multiple CVE files
        for i in range(3):
            cve_file = tmp_path / f"cves_{i}.json"
            cve_file.write_text(json.dumps({
                "cves": [
                    {
                        "cve_id": f"CVE-2021-{1000+i:05d}",
                        "cvss_base_score": 5.0 + i,
                        "affected_component": "test",
                        "published_date": "2021-12-10T00:00:00Z"
                    }
                ]
            }))

        asset_data = {
            "assets": [
                {"subsystem": "HIS门诊", "business_weight": 0.9, "asset_id": "A1"}
            ]
        }
        asset_file = tmp_path / "assets.json"
        asset_file.write_text(json.dumps(asset_data))

        # Process files
        cve_files = list(tmp_path.glob("cves_*.json"))
        assert len(cve_files) == 3

        asset_inventory = load_asset_inventory(str(asset_file))
        quantifier = RiskQuantifier()
        exporter = JsonExporter()

        for cve_file in cve_files:
            cve_list = load_cve_list(str(cve_file))
            result = quantifier.quantify(cve_list, asset_inventory)
            assert result.total_cves == 1


class TestExportCommand:
    """Test export command logic."""

    def test_export_json_format(self, tmp_path):
        """Test export generates valid JSON."""
        from his_vuln_risk_quant.src.cli import load_cve_list, load_asset_inventory, RiskQuantifier, JsonExporter

        cve_data = {
            "cves": [
                {
                    "cve_id": "CVE-2021-44228",
                    "cvss_base_score": 10.0,
                    "affected_component": "log4j",
                    "published_date": "2021-12-10T00:00:00Z",
                    "description": "Log4Shell"
                }
            ]
        }
        asset_data = {
            "assets": [
                {"subsystem": "HIS门诊", "business_weight": 0.9, "asset_id": "A1"}
            ]
        }
        cve_file = tmp_path / "cves.json"
        asset_file = tmp_path / "assets.json"
        cve_file.write_text(json.dumps(cve_data))
        asset_file.write_text(json.dumps(asset_data))

        cve_list = load_cve_list(str(cve_file))
        asset_inventory = load_asset_inventory(str(asset_file))
        quantifier = RiskQuantifier()
        result = quantifier.quantify(cve_list, asset_inventory)

        exporter = JsonExporter()
        json_content = exporter.export(result)

        # Should be valid JSON
        parsed = json.loads(json_content)
        assert "summary" in parsed
        assert "vulnerability_list" in parsed


class TestConfigCommands:
    """Test config subcommands."""

    def test_config_path_resolution(self):
        """Test config path resolves to project root config.yaml."""
        from his_vuln_risk_quant.src.cli import get_config_path
        path = get_config_path(None)
        # Should be round_root/config.yaml (round_root is his-vuln-risk-quant/)
        assert path.name == "config.yaml"

    def test_config_set_weight_invalid_value(self):
        """Test set-weight rejects invalid weight values."""
        from his_vuln_risk_quant.src.config import AppConfig
        config = AppConfig.default()
        with pytest.raises(ValueError, match="between 0.0 and 1.0"):
            config.set_business_weight("HIS门诊", 1.5)

    def test_config_get_business_weight(self):
        """Test get_business_weight returns correct value."""
        from his_vuln_risk_quant.src.config import AppConfig
        config = AppConfig.default()
        assert config.get_business_weight("HIS门诊") == 0.9
        assert config.get_business_weight("不存在") is None

    def test_config_set_and_save(self, tmp_path):
        """Test set weight and save configuration."""
        from his_vuln_risk_quant.src.config import AppConfig, save_config, load_config

        config = AppConfig.default()
        config.set_business_weight("HIS门诊", 0.95)

        config_file = tmp_path / "test_config.yaml"
        save_config(config, config_file)

        loaded = load_config(config_file)
        assert loaded.get_business_weight("HIS门诊") == 0.95

    def test_config_import_export_roundtrip(self, tmp_path):
        """Test config import/export produces identical files."""
        from his_vuln_risk_quant.src.config import AppConfig, save_config, load_config

        config = AppConfig.default()
        config.set_business_weight("LIS", 0.8)

        source = tmp_path / "source.yaml"
        target = tmp_path / "target.yaml"

        save_config(config, source)
        loaded = load_config(source)
        save_config(loaded, target)

        loaded_target = load_config(target)
        assert loaded_target.get_business_weight("LIS") == 0.8


if __name__ == "__main__":
    pytest.main([__file__, "-v"])