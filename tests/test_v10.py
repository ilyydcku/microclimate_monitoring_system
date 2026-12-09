"""Приемочные и регрессионные проверки подсистемы v1.0."""
import json
import logging
from pathlib import Path
from uuid import uuid4

import pytest

from app.audit_log import AuditLog, AuditUnavailable, EVENTS, safe_id
from app.safe_read import run_read
from demo_v10 import run as integration
from experiment_pr10 import run, read_events


def test_experiments(tmp_path):
    directory = run(tmp_path / "experiments")
    assert len(read_events(directory / "security.jsonl")) == 18
    assert len((directory / "observations.csv").read_text().splitlines()) == 68
    assert json.loads((directory / "profile-p1.json").read_text())["markers_found"] == 0


def test_real_integration(tmp_path):
    results = integration(tmp_path / "integration")
    assert any(r.get("status") == 503 for r in results)
    assert any(r.get("code") == "AUDIT_OPEN_FAILED" for r in results)


@pytest.mark.parametrize("value", ["a\nb", "a\rb", "x" * 65, 7, "", "Я", "\x00"])
def test_invalid_identifiers(value):
    assert safe_id(value) == "[invalid]"


@pytest.mark.parametrize("value", [None, "U-1", "R:1", "x" * 64])
def test_valid_identifiers(value):
    assert safe_id(value) == value


def test_allowlist(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditLog(path) as audit:
        audit.emit("AUTH_REJECT", uuid4().hex, details={
            "reason_code": {"nested": "MARKER"}, "email": "private@example.test", "Password": "SECRET"})
    assert read_events(path)[0]["details"] == {"reason_code": "UNSPECIFIED", "email": "[masked]"}
    assert "SECRET" not in path.read_text()


def test_ids_and_schema(tmp_path):
    path = tmp_path / "audit.jsonl"
    rid = uuid4().hex
    with AuditLog(path) as audit:
        audit.emit("AUTH_OK", rid, actor_id="U-1")
        audit.emit("READ_OK", rid, actor_id="U-1")
        with pytest.raises(ValueError):
            audit.emit("AUTH_OK", "bad")
        with pytest.raises(KeyError):
            audit.emit("UNKNOWN", rid)
    a, b = read_events(path)
    assert a["request_id"] == b["request_id"] == rid and a["event_id"] != b["event_id"]
    assert set(a) == {"schema_version", "timestamp", "event_id", "request_id", "event_code",
                      "level", "outcome", "actor_id", "resource_id", "details"}
    assert a["timestamp"].endswith("+00:00")


def test_rotation(tmp_path):
    path = tmp_path / "security.jsonl"
    with AuditLog(path) as audit:
        for _ in range(1200):
            audit.emit("READ_OK", uuid4().hex, actor_id="U-1", resource_id="R-1")
    files = list(tmp_path.glob("security.jsonl*"))
    assert len(files) == 4
    assert all(f.stat().st_size <= 65_536 for f in files)
    assert 0 < sum(len(read_events(f)) for f in files) < 1200


def test_closed_and_open_failure(tmp_path):
    with pytest.raises(AuditUnavailable, match="AUDIT_OPEN_FAILED"):
        AuditLog(tmp_path)
    audit = AuditLog(tmp_path / "log.jsonl")
    audit.close()
    audit.close()
    with pytest.raises(AuditUnavailable):
        audit.emit("READ_OK", uuid4().hex)
    status, body = run_read(audit, lambda _: "SECRET")
    assert status == 503 and "data" not in body


def test_filtered_events(tmp_path):
    path = tmp_path / "log.jsonl"
    with AuditLog(path, min_level=logging.WARNING) as audit:
        for event in EVENTS:
            audit.emit(event, uuid4().hex)
    assert {e["event_code"] for e in read_events(path)} == {
        "AUTH_REJECT", "ACCESS_REJECT", "DATA_INTEGRITY_ERROR", "INTERNAL_ERROR"}
