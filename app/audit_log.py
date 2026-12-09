"""Безопасный JSONL-аудит v1.0 (ПР № 10)."""
import json
import logging
import os
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from uuid import uuid4

EVENTS = {
    "AUTH_OK": (logging.INFO, "success"),
    "AUTH_REJECT": (logging.WARNING, "denied"),
    "READ_OK": (logging.INFO, "success"),
    "ACCESS_REJECT": (logging.WARNING, "denied"),
    "DATA_INTEGRITY_ERROR": (logging.ERROR, "failure"),
    "INTERNAL_ERROR": (logging.ERROR, "failure"),
}
REASONS = {"BAD_CREDENTIALS", "POLICY_DENIED", "INVALID_DATA"}


class AuditUnavailable(RuntimeError):
    pass


class CheckedFileHandler(RotatingFileHandler):
    def handleError(self, record):
        raise AuditUnavailable("AUDIT_WRITE_FAILED") from None


def safe_id(value):
    if value is None:
        return None
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
        return value
    return "[invalid]"


class AuditLog:
    def __init__(self, path, min_level=logging.INFO):
        self.logger = logging.Logger("pr10.audit", level=min_level)
        self.logger.propagate = False
        try:
            self.handler = CheckedFileHandler(
                path, maxBytes=65_536, backupCount=3, encoding="utf-8")
        except OSError:
            raise AuditUnavailable("AUDIT_OPEN_FAILED") from None
        self.handler.setFormatter(logging.Formatter("%(message)s"))
        self.logger.addHandler(self.handler)
        self.closed = False

    def emit(self, event_code, request_id, *, actor_id=None, resource_id=None, details=None):
        if self.closed:
            raise AuditUnavailable("AUDIT_WRITE_FAILED")
        level, outcome = EVENTS[event_code]
        if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
            raise ValueError("INVALID_REQUEST_ID")
        details = details or {}
        safe_details = {}
        if "reason_code" in details:
            reason = details["reason_code"]
            safe_details["reason_code"] = (
                reason if isinstance(reason, str) and reason in REASONS else "UNSPECIFIED")
        if "email" in details:
            safe_details["email"] = "[masked]"
        event = {
            "schema_version": 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_id": uuid4().hex,
            "request_id": request_id,
            "event_code": event_code,
            "level": logging.getLevelName(level),
            "outcome": outcome,
            "actor_id": safe_id(actor_id),
            "resource_id": safe_id(resource_id),
            "details": safe_details,
        }
        self.logger.log(level, json.dumps(event, ensure_ascii=True, separators=(",", ":")))

    def close(self):
        if not self.closed:
            self.closed = True
            self.logger.removeHandler(self.handler)
            self.handler.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def open_audit():
    """Путь задается сервером, а не параметрами клиентского запроса."""
    default = Path.home() / "ProtectedSoftwareLab" / "microclimate_monitoring_system" / "pr10" / "security.jsonl"
    path = Path(os.environ.get("PR10_AUDIT_PATH") or default)
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        raise AuditUnavailable("AUDIT_OPEN_FAILED") from None
    return AuditLog(path)
