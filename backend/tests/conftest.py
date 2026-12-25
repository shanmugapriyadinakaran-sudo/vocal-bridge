from __future__ import annotations

import base64
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_default.db")
os.environ.setdefault("JWT_SECRET_KEY", "test_jwt_secret_key_minimum_32_bytes_123456")
os.environ.setdefault(
    "MASTER_KEK_B64",
    base64.urlsafe_b64encode(b"0" * 32).decode("ascii"),
)
os.environ.setdefault("COOKIE_SECURE", "true")
os.environ.setdefault("WEBAUTHN_RP_ID", "localhost")
os.environ.setdefault("WEBAUTHN_EXPECTED_ORIGINS", "https://localhost:5173,http://localhost:5173")
