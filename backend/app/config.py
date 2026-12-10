from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = f"sqlite:///{(BACKEND_DIR / 'data' / 'unforged.db').as_posix()}"
    jwt_secret: str = "dev-local-jwt-secret-change-in-production-32bytes"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    claim_hmac_key: str = "dev-local-claim-hmac-key-change-in-production-32bytes"
    receipt_cli_path: str = str(PROJECT_ROOT / "build" / "receipt_cli")
    keys_dir: str = str(Path.home() / ".config" / "receipt-verifier" / "unforged-keys")
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    verify_rate_limit: str = "60/minute"
    seed_demo_data: bool = True

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_keys_dir(self) -> Path:
        return Path(self.keys_dir).expanduser().resolve()

    @property
    def resolved_cli_path(self) -> Path:
        p = Path(self.receipt_cli_path)
        if not p.is_absolute():
            p = (BACKEND_DIR / p).resolve()
        return p


settings = Settings()
