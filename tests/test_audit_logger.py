"""Tests for audit logger module."""

import json
import os
import tempfile
from pathlib import Path
import pytest

# Setup path to import from his_vuln_risk_quant
import sys
PACKAGE_ROOT = Path(__file__).parent.parent / "his_vuln_risk_quant"
sys.path.insert(0, str(PACKAGE_ROOT))
sys.path.insert(0, str(PACKAGE_ROOT.parent))


def cleanup_logger(logger):
    """Close logger handlers to release file locks on Windows."""
    if logger is not None:
        for handler in logger._logger.handlers[:]:
            handler.close()
            logger._logger.removeHandler(handler)


class TestAuditLogger:
    """Test cases for AuditLogger."""

    def test_singleton_pattern(self):
        """Test that AuditLogger uses singleton pattern."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger

        # Create two instances and verify they are the same
        logger1 = AuditLogger.get_instance(log_path="/tmp/test_audit_1.log")
        logger2 = AuditLogger.get_instance(log_path="/tmp/test_audit_2.log")

        # They should be the same instance since we use singleton
        # (second call with different path doesn't replace existing)
        assert logger1 is logger2

    def test_audit_record_format(self):
        """Test that audit records have correct format."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            # Force fresh instance with a unique path
            from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL
            AL._instance = None  # Reset singleton
            logger = AL(log_path=temp_path)

            logger.write(
                action="test.action",
                user="test_user",
                input_summary={"key": "value"},
                output_summary={"result": "ok"},
                duration_ms=100,
            )

            # Flush the handler
            for handler in logger._logger.handlers:
                handler.flush()

            # Read the log file and verify JSONL format
            with open(temp_path, "r", encoding="utf-8") as f:
                line = f.readline()
                record = json.loads(line)

            assert "timestamp" in record
            assert record["user"] == "test_user"
            assert record["action"] == "test.action"
            assert record["input_summary"] == {"key": "value"}
            assert record["output_summary"] == {"result": "ok"}
            assert record["duration_ms"] == 100

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass  # Ignore on Windows

    def test_log_api_call(self):
        """Test API call logging."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            AL._instance = None
            logger = AL(log_path=temp_path)

            logger.log_api_call(
                method="POST",
                path="/quantify",
                status_code=200,
                duration_ms=50,
                user="api_user",
                input_summary={"cve_count": 5},
            )

            for handler in logger._logger.handlers:
                handler.flush()

            with open(temp_path, "r", encoding="utf-8") as f:
                line = f.readline()
                record = json.loads(line)

            assert record["action"] == "api.post./quantify"
            assert record["user"] == "api_user"
            assert record["input_summary"]["method"] == "POST"
            assert record["input_summary"]["path"] == "/quantify"
            assert record["output_summary"]["status_code"] == 200

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass

    def test_log_cli_command(self):
        """Test CLI command logging."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            AL._instance = None
            logger = AL(log_path=temp_path)

            logger.log_cli_command(
                command="quantify",
                args={"cve": "test.json", "assets": "assets.json"},
                duration_ms=200,
                success=True,
            )

            for handler in logger._logger.handlers:
                handler.flush()

            with open(temp_path, "r", encoding="utf-8") as f:
                line = f.readline()
                record = json.loads(line)

            assert record["action"] == "cli.quantify"
            assert record["user"] == "cli"
            assert record["output_summary"]["success"] is True

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass

    def test_multiple_log_entries(self):
        """Test multiple log entries are written correctly."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            AL._instance = None
            logger = AL(log_path=temp_path)

            for i in range(5):
                logger.write(action=f"test.entry.{i}", user="test", duration_ms=i * 10)

            for handler in logger._logger.handlers:
                handler.flush()

            # Read all lines
            with open(temp_path, "r", encoding="utf-8") as f:
                lines = f.readlines()

            assert len(lines) == 5
            for i, line in enumerate(lines):
                record = json.loads(line)
                assert record["action"] == f"test.entry.{i}"

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass

    def test_extra_fields(self):
        """Test that extra fields are included in the record."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            AL._instance = None
            logger = AL(log_path=temp_path)

            logger.write(
                action="test.extra",
                user="test",
                extra={"custom_field": "custom_value", "request_id": "abc123"},
            )

            for handler in logger._logger.handlers:
                handler.flush()

            with open(temp_path, "r", encoding="utf-8") as f:
                line = f.readline()
                record = json.loads(line)

            assert "extra" in record
            assert record["extra"]["custom_field"] == "custom_value"
            assert record["extra"]["request_id"] == "abc123"

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass

    def test_timestamp_is_iso_format(self):
        """Test that timestamp is in ISO format."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL
        from datetime import datetime

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            AL._instance = None
            logger = AL(log_path=temp_path)

            logger.write(action="test.timestamp", user="test")

            for handler in logger._logger.handlers:
                handler.flush()

            with open(temp_path, "r", encoding="utf-8") as f:
                line = f.readline()
                record = json.loads(line)

            # Verify timestamp is parseable as ISO format
            timestamp = record["timestamp"]
            # Should be parseable - will raise if not ISO format
            dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            assert dt.year >= 2024  # Should be recent

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass


class TestAuditLoggerIntegration:
    """Integration tests for audit logger with API/CLI context."""

    def test_api_call_record_structure(self):
        """Test API call audit record has all required fields."""
        from his_vuln_risk_quant.src.audit.logger import AuditLogger as AL

        with tempfile.NamedTemporaryFile(suffix=".log", delete=False, mode="w") as f:
            temp_path = f.name

        try:
            AL._instance = None
            logger = AL(log_path=temp_path)

            logger.log_api_call(
                method="GET",
                path="/metrics",
                status_code=200,
                duration_ms=75,
                user="admin",
                input_summary={"query": "limit=10"},
            )

            for handler in logger._logger.handlers:
                handler.flush()

            with open(temp_path, "r", encoding="utf-8") as f:
                line = f.readline()
                record = json.loads(line)

            # Verify all required fields exist
            required_fields = ["timestamp", "user", "action", "input_summary", "output_summary", "duration_ms"]
            for field in required_fields:
                assert field in record, f"Missing required field: {field}"

            # Verify nested structure
            assert "method" in record["input_summary"]
            assert "path" in record["input_summary"]
            assert "status_code" in record["output_summary"]

        finally:
            cleanup_logger(logger)
            try:
                os.unlink(temp_path)
            except PermissionError:
                pass