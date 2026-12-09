"""Серии A–F и профиль П1, вариант 17. Только синтетические данные."""
import csv
import hmac
import json
import logging
import sys
from contextlib import nullcontext, redirect_stderr
from io import StringIO
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from uuid import uuid4

from app.audit_log import AuditLog, EVENTS
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError
from app.safe_read import run_read

MARKERS = ("PW_PR10_571", "TOK_PR10_842", "NOTE_PR10_316")
SAMPLE = "Учебное значение"


def save(writer, series, trial, **metrics):
    for metric, value in metrics.items():
        writer.writerow((series, trial, metric, value))


def read_events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def fail_access(request_id):
    raise AccessDenied(MARKERS[0])


def fail_integrity(request_id):
    raise ProtectedFieldError(MARKERS[1])


def fail_internal(request_id):
    raise RuntimeError(f"db_password={MARKERS[0]}; /private/config.ini")


def run(directory):
    directory = Path(directory)
    directory.mkdir(exist_ok=False)
    journal = directory / "security.jsonl"
    with (directory / "observations.csv").open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("series", "trial", "metric", "value"))
        with AuditLog(journal) as audit:
            for trial in range(1, 4):
                probe = "guest\r\nAUTH_OK actor_id=admin"
                plain = f"AUTH_REJECT actor_id={probe}\n"
                encoded = json.dumps({"event_code": "AUTH_REJECT", "input": probe})
                save(writer, "A0", trial, physical_lines=len(plain.splitlines()))
                save(writer, "A1", trial, physical_lines=len(encoded.splitlines()))
                assert json.loads(encoded)["event_code"] == "AUTH_REJECT"
                audit.emit("AUTH_REJECT", uuid4().hex, actor_id=probe)
                last = read_events(journal)[-1]
                save(writer, "A2", trial, invalid_id=int(last["actor_id"] == "[invalid]"))
                details = {"password": MARKERS[0], "token": MARKERS[1],
                           "private_note": MARKERS[2], "email": "student@example.test"}
                save(writer, "B0", trial, secret_markers=sum(m in json.dumps(details) for m in MARKERS))
                audit.emit("AUTH_REJECT", uuid4().hex, details=details)
                saved = read_events(journal)[-1]
                save(writer, "B1", trial, secret_markers=sum(m in json.dumps(saved) for m in MARKERS),
                     email_masked=int(saved["details"].get("email") == "[masked]"))
                for series, operation in (("C0", lambda _: SAMPLE), ("C1", fail_access),
                                          ("C2", fail_integrity), ("C3", fail_internal)):
                    status, body = run_read(audit, operation, actor_id="U-01", resource_id="R-001")
                    last = read_events(journal)[-1]
                    save(writer, series, trial, status=status,
                         correlation_match=int(body["request_id"] == last["request_id"]),
                         secret_markers=sum(m in json.dumps(body) for m in MARKERS))
        for series, level in (("D0", logging.INFO), ("D1", logging.WARNING)):
            path = directory / f"{series}.jsonl"
            with AuditLog(path, min_level=level) as audit:
                for code in EVENTS:
                    audit.emit(code, uuid4().hex)
            save(writer, series, 1, saved_events=len(read_events(path)))
        failed_id = None
        with AuditLog(directory / "fault.jsonl") as audit:
            for series in ("E0", "E1", "E2"):
                fault = patch.object(audit.handler.stream, "write",
                    side_effect=OSError("SIMULATED_WRITE_FAILURE")) if series == "E1" else nullcontext()
                stderr = StringIO()
                with fault, redirect_stderr(stderr):
                    status, body = run_read(audit, lambda _: SAMPLE, actor_id="U-01", resource_id="R-001")
                if series == "E1":
                    failed_id = body["request_id"]
                    signal = stderr.getvalue().strip()
                    assert signal == f"AUDIT_WRITE_FAILED request_id={failed_id}"
                    print(signal, file=sys.stderr)
                    (directory / "fault-signal.txt").write_text(signal + "\n", encoding="utf-8")
                else:
                    assert not stderr.getvalue()
                save(writer, series, 1, status=status, data_returned=int("data" in body))
        assert failed_id not in {e["request_id"] for e in read_events(directory / "fault.jsonl")}
        key = token_bytes(32)
        original = journal.read_bytes()
        reference = hmac.digest(key, original, "sha256")
        lines = original.splitlines(keepends=True)
        copies = (("F0", original), ("F1", original.replace(b'"READ_OK"', b'"AUTH_OK"', 1)),
                  ("F2", b"".join(lines[1:])), ("F3", original + lines[0]),
                  ("F4", lines[1] + lines[0] + b"".join(lines[2:])))
        for series, data in copies:
            save(writer, series, 1, integrity_match=int(hmac.compare_digest(
                reference, hmac.digest(key, data, "sha256"))))
    profile(directory)
    verify(directory)
    return directory


def profile(directory):
    details = {"Password": "P1_PASSWORD", "nested": {"secret": "P1_NESTED"},
               "authorization": "P1_AUTHORIZATION", "reason_code": "P1_REASON"}
    path = directory / "profile-p1.jsonl"
    with AuditLog(path) as audit:
        audit.emit("AUTH_REJECT", uuid4().hex, details=details)
    saved = read_events(path)[0]
    result = {"input": details, "saved": saved,
              "markers_found": sum(m in json.dumps(saved) for m in
                  ("P1_PASSWORD", "P1_NESTED", "P1_AUTHORIZATION", "P1_REASON"))}
    (directory / "profile-p1.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    assert saved["details"] == {"reason_code": "UNSPECIFIED"} and result["markers_found"] == 0


def verify(directory):
    expected = {
        "A0": {"physical_lines": 2}, "A1": {"physical_lines": 1}, "A2": {"invalid_id": 1},
        "B0": {"secret_markers": 3}, "B1": {"secret_markers": 0, "email_masked": 1},
        **{f"C{i}": {"status": s, "correlation_match": 1, "secret_markers": 0}
           for i, s in enumerate((200, 403, 500, 500))},
        "D0": {"saved_events": 6}, "D1": {"saved_events": 4},
        **{f"E{i}": {"status": s, "data_returned": d}
           for i, (s, d) in enumerate(((200, 1), (503, 0), (200, 1)))},
        **{f"F{i}": {"integrity_match": int(i == 0)} for i in range(5)},
    }
    with (directory / "observations.csv").open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    target = {(code, str(trial), metric): str(value) for code, metrics in expected.items()
              for trial in range(1, 4 if code[0] in "ABC" else 2)
              for metric, value in metrics.items()}
    actual = {(r["series"], r["trial"], r["metric"]): r["value"] for r in rows}
    assert len(rows) == len(target) == 67 and actual == target
    events = read_events(directory / "security.jsonl")
    assert len(events) == 18 and len({e["event_id"] for e in events}) == 18
    assert len({e["request_id"] for e in events}) == 18
    assert [e["event_code"] for e in events] == [
        "AUTH_REJECT", "AUTH_REJECT", "READ_OK", "ACCESS_REJECT",
        "DATA_INTEGRITY_ERROR", "INTERNAL_ERROR"] * 3
    assert not any(m in json.dumps(events) for m in MARKERS)
    lines = ["Measurements: 67/67", "Main journal: 18/18"]
    for code in expected:
        count = sum(r["series"] == code for r in rows)
        lines.append(f"{code}: {count}/{count} OK")
    for name, codes in (("D0", set(EVENTS)), ("D1", {c for c, (level, _) in EVENTS.items() if level >= logging.WARNING})):
        saved = [e["event_code"] for e in read_events(directory / f"{name}.jsonl")]
        assert set(saved) == codes and len(saved) == len(codes)
        lines.append(f"{name}: {len(saved)}/6 ({len(saved)/6:.1%}); " + ", ".join(saved))
    fault = read_events(directory / "fault.jsonl")
    assert [e["event_code"] for e in fault] == ["READ_OK", "READ_OK"]
    lines += ["Fault journal: 2 successful reads", "P1: 0/4 secret markers; UNSPECIFIED"]
    (directory / "protocol.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "pr10_results")
