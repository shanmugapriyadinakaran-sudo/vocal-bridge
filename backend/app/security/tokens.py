from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
from jwt import InvalidTokenError
from sqlalchemy import update
from sqlalchemy.orm import Session

from ..config import Settings
from ..models import RefreshToken, User, utcnow


class TokenError(Exception):
    """Base error for access/refresh token validation failures."""


class RefreshTokenReuseError(TokenError):
    """Raised when a previously rotated/revoked refresh token is replayed."""


def ensure_utc(dt: datetime) -> datetime:
    """Normalize SQLite-retrieved datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def create_access_token(user_id: str, email: str, settings: Settings) -> tuple[str, int]:
    """Mint a short-lived JWT access token (held in React memory only)."""
    now = utcnow()
    ttl = settings.access_token_ttl_seconds
    payload = {
        "sub": user_id,
        "email": email,
        "type": "access",
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, ttl


def decode_access_token(token: str, settings: Settings) -> dict:
    """Validate and decode an incoming JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "jti", "type"]},
        )
    except InvalidTokenError as exc:
        raise TokenError("Invalid or expired access token.") from exc

    if payload.get("type") != "access":
        raise TokenError("Invalid token type.")
    return payload


def hash_refresh_token(raw_token: str) -> str:
    """Hash an opaque refresh token with SHA-256 before persistence."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_refresh_token(
    db: Session,
    user_id: str,
    settings: Settings,
    family_id: str | None = None,
) -> tuple[str, RefreshToken]:
    """Create and persist a new opaque rotating refresh token."""
    raw_token = secrets.token_urlsafe(48)
    now = utcnow()
    row = RefreshToken(
        user_id=user_id,
        family_id=family_id or str(uuid4()),
        token_hash=hash_refresh_token(raw_token),
        expires_at=now + timedelta(seconds=settings.refresh_token_ttl_seconds),
    )
    db.add(row)
    db.flush()
    return raw_token, row


def rotate_refresh_token(
    db: Session, raw_token: str, settings: Settings
) -> tuple[User, str, RefreshToken]:
    """
    Rotate an existing refresh token.
    If an already-revoked token is presented (reuse detected), revoke the entire
    token family immediately and raise RefreshTokenReuseError.
    """
    if not raw_token:
        raise TokenError("Missing refresh token.")

    token_hash = hash_refresh_token(raw_token)
    row = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if row is None:
        raise TokenError("Unrecognized refresh token.")

    now = utcnow()

    if row.revoked_at is not None:
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.family_id == row.family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        db.commit()
        raise RefreshTokenReuseError(
            "Refresh token reuse detected; token family revoked."
        )

    if ensure_utc(row.expires_at) <= now:
        row.revoked_at = now
        db.commit()
        raise TokenError("Refresh token expired.")

    user = db.query(User).filter(User.id == row.user_id).first()
    if user is None:
        raise TokenError("User no longer exists.")

    new_raw, new_row = issue_refresh_token(
        db=db, user_id=user.id, settings=settings, family_id=row.family_id
    )
    row.revoked_at = now
    row.replaced_by_id = new_row.id
    db.commit()
    return user, new_raw, new_row


def revoke_refresh_token_by_raw(db: Session, raw_token: str) -> None:
    """Revoke the token family associated with the supplied refresh token."""
    if not raw_token:
        return
    token_hash = hash_refresh_token(raw_token)
    row = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if row is None:
        return
    now = utcnow()
    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.family_id == row.family_id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    db.commit()
