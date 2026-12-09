"""Внешняя граница консольного стенда v1.0 поверх сервисов v0.7–v0.9."""
from uuid import uuid4

from app.crypto_service import ProtectedRequestService
from app.safe_read import error_response, record_event, run_read


class AuditApplication:
    def __init__(self, auth, db, audit):
        self.auth, self.db, self.audit = auth, db, audit

    def login(self, login, password):
        request_id = uuid4().hex
        token = None
        actor = None
        try:
            token = self.auth.login(login, password)
            if token is None:
                status, event = 401, "AUTH_REJECT"
            else:
                uid = self.auth.resolve(token)
                if type(uid) is not int or uid <= 0:
                    raise RuntimeError("Invalid authenticated subject")
                actor = f"U-{uid}"
                status, event = 200, "AUTH_OK"
        except Exception:
            status, event = 500, "INTERNAL_ERROR"
        details = {"reason_code": "BAD_CREDENTIALS"} if status == 401 else None
        if not record_event(self.audit, event, request_id, actor_id=actor, details=details):
            status = 503
        if status == 200:
            return status, {"request_id": request_id, "token": token}
        if token is not None:
            # Не выдаем токен при отказе аудита; отзываем созданный сеанс.
            try:
                self.auth.logout(token)
            except Exception:
                # Не раскрываем внутренние сведения; токен клиенту не передан.
                pass
        return error_response(status, request_id)

    def read_private_note(self, token, record_id):
        actor = None

        def resolve(value):
            nonlocal actor
            uid = self.auth.resolve(value)
            if type(uid) is int and uid > 0:
                actor = f"U-{uid}"
            return uid

        def operation(request_id):
            service = ProtectedRequestService(self.db, resolve)
            return service.read_private_note(token, record_id)

        resource = f"R-{record_id}" if type(record_id) is int and record_id > 0 else None
        return run_read(self.audit, operation, actor_id=lambda: actor, resource_id=resource)
