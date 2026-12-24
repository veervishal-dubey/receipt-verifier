from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..audit_utils import record_audit
from ..database import get_db
from ..models import Charity, User
from ..schemas import AdminRegisterRequest, CharityRegisterRequest, LoginRequest
from ..security import create_access_token, get_current_user, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _serialize_user(user: User) -> dict:
    charity_data = None
    if user.charity is not None:
        charity_data = {
            "id": user.charity.id,
            "charityNumber": user.charity.charity_number,
            "name": user.charity.name,
            "registration80g": user.charity.registration_80g,
            "address": user.charity.address,
            "verifiedStatus": user.charity.verified_status,
        }
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role,
        "charity": charity_data,
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_charity(payload: CharityRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing_email = db.scalar(select(User).where(User.email == payload.email))
    if existing_email:
        raise HTTPException(status_code=409, detail="Email is already registered")

    existing_charity = db.scalar(select(Charity).where(Charity.charity_number == payload.charity_number))
    if existing_charity:
        raise HTTPException(status_code=409, detail="Charity PAN/number is already registered")

    charity = Charity(
        charity_number=payload.charity_number,
        name=payload.charity_name.strip(),
        registration_80g=payload.registration_80g.strip(),
        address=payload.address.strip(),
        verified_status="verified",
    )
    db.add(charity)
    db.flush()

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        role="charity",
        charity_id=charity.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit(
        db,
        event_type="CHARITY_REGISTERED",
        actor_email=user.email,
        charity_number=charity.charity_number,
        details={"charityName": charity.name, "registration80g": charity.registration_80g},
        ip_address=request.client.host if request.client else None,
    )

    token = create_access_token(user)
    return {"accessToken": token, "tokenType": "bearer", "user": _serialize_user(user)}


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user.role != "charity":
        raise HTTPException(
            status_code=403,
            detail="Admin accounts must sign in through the Admin Login page.",
        )

    token = create_access_token(user)
    return {"accessToken": token, "tokenType": "bearer", "user": _serialize_user(user)}


@router.post("/admin/register", status_code=status.HTTP_201_CREATED)
def register_admin(payload: AdminRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing_email = db.scalar(select(User).where(User.email == payload.email))
    if existing_email:
        raise HTTPException(status_code=409, detail="Email is already registered")

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        role="admin",
        charity_id=None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit(
        db,
        event_type="ADMIN_REGISTERED",
        actor_email=user.email,
        details={"fullName": payload.full_name.strip()} if payload.full_name.strip() else {},
        ip_address=request.client.host if request.client else None,
    )

    token = create_access_token(user)
    return {"accessToken": token, "tokenType": "bearer", "user": _serialize_user(user)}


@router.post("/admin/login")
def login_admin(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="This portal is restricted to Admin accounts. Charity accounts must use Charity Login.",
        )

    token = create_access_token(user)
    return {"accessToken": token, "tokenType": "bearer", "user": _serialize_user(user)}


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"user": _serialize_user(user)}
