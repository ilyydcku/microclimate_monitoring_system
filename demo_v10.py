"""Реальная SQLite-интеграция ПР10 на новой синтетической базе."""
import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from unittest.mock import patch

from app.audit_application import AuditApplication
from app.audit_log import AuditUnavailable, open_audit
from app.auth import AuthService
from app.authorization import initialize_authorization
from app.crypto_fields import KEY_VAR
from app.crypto_service import ProtectedRequestService, initialize_crypto
from app.repositories.requests import RequestRepository
from experiment_pr10 import read_events

PASSWORD = "Длинная учебная парольная фраза 2026!"
NOTE = "Синтетическая заметка о датчике"


def run(directory):
    directory = Path(directory)
    directory.mkdir(exist_ok=False)
    database = directory / "application.sqlite3"
    journal = directory / "security.jsonl"
    results = []

    def remember(name, response, expected, event, actor, resource=None):
        status, body = response
        last = read_events(journal)[-1]
        assert status == expected and last["event_code"] == event
        assert body["request_id"] == last["request_id"]
        assert last["actor_id"] == actor and last["resource_id"] == resource
        if status != 200:
            assert "data" not in body and "token" not in body
        safe = {k: v for k, v in body.items() if k not in ("data", "token")}
        results.append({"case": name, "status": status, "response": safe, "event": event,
                        "actor_id": actor, "resource_id": resource,
                        "data_returned": "data" in body, "correlation_match": True})
        print(f"{name}: {status} {event} actor={actor} request_id={body['request_id']}")
        return body

    with patch.dict(os.environ, {KEY_VAR: token_hex(32), "PR10_AUDIT_PATH": str(journal)}):
        with open_audit() as audit, closing(sqlite3.connect(database, isolation_level=None)) as db:
            auth = AuthService(database)
            auth.initialize()
            RequestRepository(database).initialize()
            initialize_authorization(db)
            initialize_crypto(db)
            app = AuditApplication(auth, db, audit)
            users = {}
            for name, role in (("owner", "user"), ("other", "user"), ("operator", "operator"),
                               ("admin", "admin"), ("specialist", "specialist")):
                uid, _ = auth.register("pr10_" + name, PASSWORD)
                db.execute("UPDATE users SET role=?, department_id=10 WHERE id=?", (role, uid))
                users[name] = uid
            tokens = {}
            remember("Rejected login", app.login("pr10_owner", "incorrect"), 401, "AUTH_REJECT", None)
            for name, uid in users.items():
                tokens[name] = remember("Login " + name, app.login("pr10_" + name, PASSWORD),
                                        200, "AUTH_OK", f"U-{uid}")["token"]
            service = ProtectedRequestService(db, auth.resolve)
            rid = service.create_protected_request(tokens["owner"], "Проверка датчика", NOTE)
            resource = f"R-{rid}"
            for name, expected in (("owner", 200), ("other", 403), ("operator", 200),
                                   ("admin", 403), ("specialist", 403)):
                body = remember("Read " + name, app.read_private_note(tokens[name], rid), expected,
                                "READ_OK" if expected == 200 else "ACCESS_REJECT",
                                f"U-{users[name]}", resource)
                if expected == 200:
                    assert body["data"] == NOTE
            stored = db.execute("SELECT private_note FROM requests WHERE id=?", (rid,)).fetchone()[0]
            db.execute("UPDATE requests SET private_note=? WHERE id=?", ("invalid." + stored, rid))
            remember("Tampered field", app.read_private_note(tokens["owner"], rid), 500,
                     "DATA_INTEGRITY_ERROR", f"U-{users['owner']}", resource)
            db.execute("UPDATE requests SET private_note=? WHERE id=?", (stored, rid))
            with patch("app.crypto_service.decrypt_field", side_effect=RuntimeError("PRIVATE_MARKER")):
                remember("Unexpected error", app.read_private_note(tokens["owner"], rid), 500,
                         "INTERNAL_ERROR", f"U-{users['owner']}", resource)
            with patch.object(audit.handler.stream, "write", side_effect=OSError("simulated")):
                status, body = app.read_private_note(tokens["owner"], rid)
            assert status == 503 and "data" not in body
            assert body["request_id"] not in {e["request_id"] for e in read_events(journal)}
            results.append({"case": "Audit failure", "status": status, "response": body,
                            "data_returned": False, "event": None})
            print(f"Audit failure: 503 request_id={body['request_id']}")
            assert remember("Recovered read", app.read_private_note(tokens["owner"], rid), 200,
                            "READ_OK", f"U-{users['owner']}", resource)["data"] == NOTE
            for token in tokens.values():
                auth.logout(token)
        assert audit.closed
        with patch.dict(os.environ, {"PR10_AUDIT_PATH": str(directory)}):
            try:
                open_audit()
            except AuditUnavailable:
                print("Startup rejected: AUDIT_OPEN_FAILED")
                results.append({"case": "Startup rejected", "code": "AUDIT_OPEN_FAILED"})
            else:
                raise AssertionError("Audit open failure not detected")
    log = journal.read_text(encoding="utf-8")
    assert not any(s in log for s in (PASSWORD, NOTE, "PRIVATE_MARKER", *tokens.values()))
    (directory / "integration.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print("Audit handler closed; secret values absent from journal.")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    run(parser.parse_args().directory)
