from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "OfferTrust"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    PORT: int = 8000

    # Database
    DATABASE_URL: str = "sqlite:///./offertrust.db"

    # Security & Auth
    SECRET_KEY: str = "offertrust-insecure-dev-secret-key-change-in-production-32chars"
    JWT_SECRET: str = ""
    VERIFICATION_SECRET: str = "offertrust-dev-verification-secret-key-32chars"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Cookie Configuration
    ACCESS_TOKEN_COOKIE_NAME: str = "access_token"
    CSRF_COOKIE_NAME: str = "csrf_token"

    # Fernet key for encrypting compensation terms
    FERNET_KEY: str = "8LxjZAeFXawaf39uFsQtLEI7LbB-mbi0lvHBdfxqBSw="
    ENCRYPTION_KEY: str = ""

    # CSRF
    CSRF_SECRET: str = "offertrust-dev-csrf-secret"

    # Demo Mode Flag
    DEMO_MODE: bool = True

    # CORS & Hosts
    ALLOWED_HOSTS: list[str] = ["*"]
    CORS_ORIGINS: list[str] = ["http://localhost:8000", "http://127.0.0.1:8000"]

    # AI Integration
    GEMINI_API_KEY: str = ""

    # Upload constraints (Strict 5 MB max as requested in Step 3)
    MAX_UPLOAD_SIZE_BYTES: int = 5 * 1024 * 1024  # 5 MB
    UPLOAD_DIR: str = "uploads"
    ALLOWED_EXTENSIONS: list[str] = [".pdf", ".png", ".jpg", ".jpeg", ".txt"]
    ALLOWED_MIME_TYPES: list[str] = [
        "application/pdf",
        "image/png",
        "image/jpeg",
        "text/plain",
    ]

    # Verdict Scoring Thresholds
    VERDICT_GENUINE_THRESHOLD: int = 75
    VERDICT_REVIEW_THRESHOLD: int = 40
    SALARY_BANDS_PATH: str = "config/salary_bands.json"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    @property
    def encryption_key(self) -> str:
        """Return ENCRYPTION_KEY if set and valid Fernet key, otherwise fallback to FERNET_KEY."""
        if self.ENCRYPTION_KEY and not self.ENCRYPTION_KEY.startswith("replace-with"):
            try:
                from cryptography.fernet import Fernet
                Fernet(self.ENCRYPTION_KEY.encode("utf-8"))
                return self.ENCRYPTION_KEY
            except Exception:
                pass
        return self.FERNET_KEY

    @property
    def jwt_secret_key(self) -> str:
        """Return JWT_SECRET if provided, otherwise fallback to SECRET_KEY in non-production."""
        if self.JWT_SECRET:
            return self.JWT_SECRET
        return self.SECRET_KEY

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.ENVIRONMENT.lower() == "production":
            missing = []
            if not self.JWT_SECRET:
                missing.append("JWT_SECRET")
            if not self.ENCRYPTION_KEY:
                missing.append("ENCRYPTION_KEY")
            if not self.VERIFICATION_SECRET or self.VERIFICATION_SECRET == "offertrust-dev-verification-secret-key-32chars":
                missing.append("VERIFICATION_SECRET")
            if missing:
                raise ValueError(f"Missing required production secrets: {', '.join(missing)}")
        return self


settings = Settings()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings singleton."""
    return Settings()
