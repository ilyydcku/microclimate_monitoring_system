"""Граница обработки ошибок; сообщения не содержат текст исключений."""
import sys
from uuid import uuid4

from app.audit_log import AuditUnavailable
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError

MESSAGES = {
    401: ("AUTH_DENIED", "Вход отклонен"),
    403: ("ACCESS_DENIED", "Доступ запрещён"),
    500: ("REQUEST_FAILED", "Не удалось выполнить запрос"),
    503: ("SERVICE_UNAVAILABLE", "Операция временно недоступна"),
}


def error_response(status, request_id):
    code, message = MESSAGES[status]
    return status, {"code": code, "message": message, "request_id": request_id}


def record_event(audit, event_code, request_id, **context):
    try:
        audit.emit(event_code, request_id, **context)
    except AuditUnavailable:
        print(f"AUDIT_WRITE_FAILED request_id={request_id}", file=sys.stderr)
        return False
    return True


def run_read(audit, operation, *, actor_id=None, resource_id=None):
    request_id = uuid4().hex
    value = None
    try:
        value = operation(request_id)
    except AccessDenied:
        status, event_code = 403, "ACCESS_REJECT"
    except ProtectedFieldError:
        status, event_code = 500, "DATA_INTEGRITY_ERROR"
    except Exception:
        status, event_code = 500, "INTERNAL_ERROR"
    else:
        status, event_code = 200, "READ_OK"
    # При интеграции субъект определяется реальным серверным сеансом во время операции.
    actor = actor_id() if callable(actor_id) else actor_id
    if not record_event(audit, event_code, request_id, actor_id=actor, resource_id=resource_id):
        status = 503
    if status == 200:
        return status, {"request_id": request_id, "data": value}
    return error_response(status, request_id)
