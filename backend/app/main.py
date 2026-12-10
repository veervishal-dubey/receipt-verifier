from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from .config import settings
from .database import Base, SessionLocal, engine
from .limiter import limiter
from .routers import audit, auth, keys, receipts, registry, verify
from .seed import seed_database


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    if settings.seed_demo_data:
        db = SessionLocal()
        try:
            seed_database(db)
        finally:
            db.close()
    yield


app = FastAPI(
    title="Unforged CR-v1 Receipt Verifier API",
    description="Offline-verifiable Ed25519 Section 80G / 80GGC donation receipt issuer, registry, and Claimed-ID store.",
    version="1.0.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(registry.router)
app.include_router(keys.router)
app.include_router(receipts.router)
app.include_router(verify.router)
app.include_router(audit.router)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "cliAvailable": settings.resolved_cli_path.exists(),
    }
