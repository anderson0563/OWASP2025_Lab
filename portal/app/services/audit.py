import json
from typing import Any

from flask import current_app

from portal.app.models import EventLog, db
from portal.app.security_modes import is_vulnerable


SKIPPED_WHEN_VULNERABLE = {
    "auth.failure",
    "authorization.denied",
    "profile.email_change",
    "profile.role_change",
    "password.reset_request",
    "password.reset_confirm",
}

SENSITIVE_KEYS = {"password", "token", "secret", "api_key", "authorization"}


def _mask_value(key: str, value: Any) -> Any:
    if any(marker in key.lower() for marker in SENSITIVE_KEYS):
        return "***masked***"
    if isinstance(value, dict):
        return {child_key: _mask_value(child_key, child_value) for child_key, child_value in value.items()}
    if isinstance(value, list):
        return [_mask_value(key, item) for item in value]
    return value


def _serialize(details: Any) -> str:
    safe_details = details
    if not is_vulnerable():
        if isinstance(details, dict):
            safe_details = {key: _mask_value(key, value) for key, value in details.items()}
        else:
            safe_details = str(details)
    return json.dumps(safe_details, ensure_ascii=True, sort_keys=True)


def record_event(event_type: str, username: str | None, details: Any, alert: bool = False):
    if is_vulnerable() and event_type in SKIPPED_WHEN_VULNERABLE:
        current_app.logger.debug("Vulnerable mode skipped audit event %s", event_type)
        return None
    event = EventLog(
        event_type=event_type,
        username=username,
        details=_serialize(details),
        is_alert=alert,
    )
    db.session.add(event)
    db.session.commit()
    return event

