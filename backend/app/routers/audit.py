import json
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import AuditLog, User
from ..security import get_current_user

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


@router.get("")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    if user.role != "admin" and user.charity is not None:
        stmt = (
            select(AuditLog)
            .where(AuditLog.charity_number == user.charity.charity_number)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
        )
    rows = db.scalars(stmt).all()
    return {
        "logs": [
            {
                "id": r.id,
                "eventType": r.event_type,
                "actorEmail": r.actor_email,
                "charityNumber": r.charity_number,
                "keyFingerprint": r.key_fingerprint,
                "details": json.loads(r.details_json or "{}"),
                "createdAt": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }
