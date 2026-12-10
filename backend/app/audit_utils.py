import json
from typing import Any
from sqlalchemy.orm import Session
from .models import AuditLog


def record_audit(
    db: Session,
    event_type: str,
    actor_email: str | None = None,
    charity_number: str | None = None,
    key_fingerprint: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> None:
    safe_details = dict(details or {})
    # Defensive scrub: never allow secret keys or passphrases into audit logs
    for forbidden in ("passphrase", "secretKey", "secret_key", "password", "key_path"):
        safe_details.pop(forbidden, None)

    entry = AuditLog(
        event_type=event_type,
        actor_email=actor_email,
        charity_number=charity_number,
        key_fingerprint=key_fingerprint,
        details_json=json.dumps(safe_details, separators=(",", ":")),
        ip_address=ip_address,
    )
    db.add(entry)
    db.commit()
