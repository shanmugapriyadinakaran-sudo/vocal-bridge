from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, EmailStr, Field


class RegisterPasswordRequest(BaseModel):
    email: EmailStr
    display_name: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=10, max_length=128)


class LoginPasswordRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserSummary(BaseModel):
    id: str
    email: str
    display_name: str
    created_at: datetime


class AuthSessionResponse(BaseModel):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int
    user: UserSummary


class PasskeyRegisterOptionsRequest(BaseModel):
    email: EmailStr | None = None
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    label: str = Field(default="Primary Passkey", min_length=1, max_length=120)


class PasskeyRegisterOptionsResponse(BaseModel):
    challenge_id: str
    options: dict[str, Any]


class PasskeyRegisterVerifyRequest(BaseModel):
    challenge_id: str
    credential: dict[str, Any]
    label: str = Field(default="Primary Passkey", min_length=1, max_length=120)
    prf_enabled: bool = False


class PasskeyLoginOptionsRequest(BaseModel):
    email: EmailStr | None = None


class PasskeyLoginOptionsResponse(BaseModel):
    challenge_id: str
    options: dict[str, Any]


class PasskeyLoginVerifyRequest(BaseModel):
    challenge_id: str
    credential: dict[str, Any]


class PasskeySummary(BaseModel):
    id: str
    label: str
    prf_enabled: bool
    sign_count: int
    created_at: datetime
    last_used_at: datetime | None


class VaultItemCreateRequest(BaseModel):
    item_type: Literal["gesture_prototype", "voice_profile"]
    label: str = Field(..., min_length=1, max_length=120)
    payload: dict[str, Any]


class VaultItemResponse(BaseModel):
    id: str
    item_type: Literal["gesture_prototype", "voice_profile"]
    label: str
    payload: dict[str, Any]
    ciphertext_preview_hex: str
    created_at: datetime
    updated_at: datetime
