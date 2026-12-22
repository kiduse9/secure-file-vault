"""Environment configuration. Secret values are never logged or returned to clients."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    supabase_url: str = os.getenv("SUPABASE_URL", "").rstrip("/")
    supabase_secret_key: str = os.getenv("SUPABASE_SECRET_KEY", "")
    supabase_publishable_key: str = os.getenv("SUPABASE_PUBLISHABLE_KEY", "")
    app_origin: str = os.getenv("APP_ORIGIN", "")
    master_key: str = os.getenv("MASTER_KEY", "")
    otp_pepper: str = os.getenv("OTP_PEPPER", "")
    max_file_size_mb: int = int(os.getenv("MAX_FILE_SIZE_MB", "50"))
    session_ttl_minutes: int = int(os.getenv("SESSION_TTL_MINUTES", "10080"))
    unlock_ttl_minutes: int = int(os.getenv("UNLOCK_TTL_MINUTES", "10"))
    sms_enabled: bool = os.getenv("SMS_ENABLED", "false").lower() == "true"


settings = Settings()
