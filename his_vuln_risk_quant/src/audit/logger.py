"""Audit logging for HIS Vuln Risk Quant.

Records JSONL audit logs for all API calls and CLI commands.
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional
import threading
from logging.handlers import RotatingFileHandler


class AuditLogger:
    """Singleton audit logger with JSONL output and rotation."""

    _instance: Optional["AuditLogger"] = None
    _lock = threading.Lock()

    def __init__(
        self,
        log_path: str = "./logs/audit.log",
        max_file_size_mb: int = 10,
        max_backup_files: int = 5,
    ):
        """Initialize audit logger.

        Args:
            log_path: Path to the audit log file.
            max_file_size_mb: Maximum size of each log file in MB.
            max_backup_files: Number of backup files to keep.
        """
        self._log_path = Path(log_path)
        self._log_path.parent.mkdir(parents=True, exist_ok=True)

        self._logger = logging.getLogger("audit")
        self._logger.setLevel(logging.INFO)
        self._logger.handlers.clear()

        handler = RotatingFileHandler(
            self._log_path,
            maxBytes=max_file_size_mb * 1024 * 1024,
            backupCount=max_backup_files,
            encoding="utf-8",
        )
        handler.setLevel(logging.INFO)
        formatter = logging.Formatter("%(message)s")
        handler.setFormatter(formatter)
        self._logger.addHandler(handler)

    @classmethod
    def get_instance(
        cls,
        log_path: Optional[str] = None,
        max_file_size_mb: int = 10,
        max_backup_files: int = 5,
    ) -> "AuditLogger":
        """Get or create singleton instance."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    if log_path is None:
                        log_path = os.environ.get(
                            "AUDIT_LOG_PATH", "./logs/audit.log"
                        )
                    cls._instance = cls(log_path, max_file_size_mb, max_backup_files)
        return cls._instance

    def _create_record(
        self,
        action: str,
        user: str = "anonymous",
        input_summary: Optional[Dict[str, Any]] = None,
        output_summary: Optional[Dict[str, Any]] = None,
        duration_ms: Optional[int] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Create an audit record dictionary.

        Args:
            action: The action being performed (e.g., "api.quantify", "cli.report").
            user: User identifier (default: "anonymous").
            input_summary: Summary of input parameters (avoid logging sensitive data).
            output_summary: Summary of output/results.
            duration_ms: Duration of the operation in milliseconds.
            extra: Additional fields to include.

        Returns:
            Audit record as a dictionary.
        """
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": user,
            "action": action,
            "input_summary": input_summary or {},
            "output_summary": output_summary or {},
            "duration_ms": duration_ms,
        }
        if extra:
            record["extra"] = extra
        return record

    def write(
        self,
        action: str,
        user: str = "anonymous",
        input_summary: Optional[Dict[str, Any]] = None,
        output_summary: Optional[Dict[str, Any]] = None,
        duration_ms: Optional[int] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Write an audit log entry in JSONL format.

        Args:
            action: The action being performed.
            user: User identifier.
            input_summary: Summary of input parameters.
            output_summary: Summary of output/results.
            duration_ms: Duration of the operation in milliseconds.
            extra: Additional fields to include.
        """
        record = self._create_record(
            action=action,
            user=user,
            input_summary=input_summary,
            output_summary=output_summary,
            duration_ms=duration_ms,
            extra=extra,
        )
        self._logger.info(json.dumps(record, ensure_ascii=False))

    def log_api_call(
        self,
        method: str,
        path: str,
        status_code: int,
        duration_ms: int,
        user: str = "anonymous",
        input_summary: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log an API call.

        Args:
            method: HTTP method (GET, POST, etc.).
            path: Request path.
            status_code: HTTP response status code.
            duration_ms: Request duration in milliseconds.
            user: User identifier.
            input_summary: Summary of request input (merged with method/path).
        """
        # Merge user input with method/path defaults
        merged_input = {"method": method, "path": path}
        if input_summary:
            merged_input.update(input_summary)
        self.write(
            action=f"api.{method.lower()}.{path}",
            user=user,
            input_summary=merged_input,
            output_summary={"status_code": status_code},
            duration_ms=duration_ms,
        )

    def log_cli_command(
        self,
        command: str,
        args: Optional[Dict[str, Any]] = None,
        duration_ms: Optional[int] = None,
        success: bool = True,
    ) -> None:
        """Log a CLI command execution.

        Args:
            command: CLI command name.
            args: Command arguments (avoid logging sensitive values).
            duration_ms: Execution duration in milliseconds.
            success: Whether the command succeeded.
        """
        self.write(
            action=f"cli.{command}",
            user="cli",
            input_summary=args or {"command": command},
            output_summary={"success": success},
            duration_ms=duration_ms,
        )

    def close(self) -> None:
        """Close and flush all handlers."""
        for handler in self._logger.handlers:
            handler.close()
            self._logger.removeHandler(handler)


# Global singleton instance accessor
_audit_logger: Optional[AuditLogger] = None


def get_audit_logger() -> AuditLogger:
    """Get or create the global AuditLogger instance."""
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = AuditLogger.get_instance()
    return _audit_logger


# Convenience singleton for import
audit_logger = get_audit_logger()