from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
BACKEND_ENV_PATH = Path(__file__).resolve().parents[1] / ".env"


class Settings(BaseSettings):
    """Runtime settings loaded strictly from environment / .env files."""

    model_config = SettingsConfigDict(
        env_file=(str(ROOT_ENV_PATH), str(BACKEND_ENV_PATH)),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VocalBridge"
    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    database_url: str = "sqlite:///./vocal_bridge.db"

    jwt_secret_key: str = Field(..., min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_ttl_seconds: int = 300
    refresh_token_ttl_seconds: int = 604800

    cookie_secure: bool = True
    cookie_name: str = "vb_refresh_token"

    master_kek_b64: str = Field(..., min_length=40)

    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "VocalBridge"
    webauthn_expected_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Reserved for Phase 3/4 backend-only AI and TTS integrations
    gemini_api_key: str = ""
    tts_provider: str = "piper"
    cartesia_api_key: str = ""
    elevenlabs_api_key: str = ""

    @field_validator("master_kek_b64")
    @classmethod
    def validate_master_kek(cls, v: str) -> str:
        raw = decode_b64url_key(v)
        if len(raw) != 32:
            raise ValueError("MASTER_KEK_B64 must decode to exactly 32 bytes (AES-256).")
        return v

    def master_kek_bytes(self) -> bytes:
        return decode_b64url_key(self.master_kek_b64)

    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def webauthn_origin_list(self) -> List[str]:
        return [o.strip() for o in self.webauthn_expected_origins.split(",") if o.strip()]


def decode_b64url_key(value: str) -> bytes:
    """Decode a base64url (or standard base64) string with optional omitted padding."""
    padded = value.strip() + "=" * (-len(value.strip()) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid base64url key encoding.") from exc


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
