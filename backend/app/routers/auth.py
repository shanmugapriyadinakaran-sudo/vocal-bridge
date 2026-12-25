from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..db import get_db
from ..deps import get_current_user
from ..models import User, new_uuid
from ..schemas import (
    AuthSessionResponse,
    LoginPasswordRequest,
    RegisterPasswordRequest,
    UserSummary,
)
from ..security.crypto import generate_dek, wrap_dek
from ..security.passwords import hash_password, needs_rehash, verify_password
from ..security.tokens import (
    RefreshTokenReuseError,
    TokenError,
    create_access_token,
    issue_refresh_token,
    revoke_refresh_token_by_raw,
    rotate_refresh_token,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def set_refresh_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=raw_token,
        max_age=settings.refresh_token_ttl_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/api/v1/auth",
    )


def clear_refresh_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/api/v1/auth",
    )


def build_session_response(
    user: User, access_token: str, expires_in: int
) -> AuthSessionResponse:
    return AuthSessionResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=UserSummary(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            created_at=user.created_at,
        ),
    )


@router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_with_password(
    body: RegisterPasswordRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    normalized_email = body.email.strip().lower()
    existing = db.query(User).filter(User.email == normalized_email).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user_id = new_uuid()
    dek = generate_dek()
    wrapped_dek = wrap_dek(dek, settings.master_kek_bytes(), user_id)

    user = User(
        id=user_id,
        email=normalized_email,
        display_name=body.display_name.strip(),
        password_hash=hash_password(body.password),
        wrapped_dek=wrapped_dek,
    )
    db.add(user)
    db.flush()

    raw_refresh, _ = issue_refresh_token(db=db, user_id=user.id, settings=settings)
    db.commit()
    db.refresh(user)

    access_token, ttl = create_access_token(user.id, user.email, settings)
    set_refresh_cookie(response, raw_refresh, settings)
    return build_session_response(user, access_token, ttl)


@router.post("/login", response_model=AuthSessionResponse)
def login_with_password(
    body: LoginPasswordRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    normalized_email = body.email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()
    if user is None or user.password_hash is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not verify_password(user.password_hash, body.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)

    raw_refresh, _ = issue_refresh_token(db=db, user_id=user.id, settings=settings)
    db.commit()

    access_token, ttl = create_access_token(user.id, user.email, settings)
    set_refresh_cookie(response, raw_refresh, settings)
    return build_session_response(user, access_token, ttl)


@router.post("/refresh", response_model=AuthSessionResponse)
def refresh_access_token(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    raw_cookie = request.cookies.get(settings.cookie_name)
    if not raw_cookie:
        clear_refresh_cookie(response, settings)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token cookie.",
        )

    try:
        user, new_raw_refresh, _ = rotate_refresh_token(
            db=db, raw_token=raw_cookie, settings=settings
        )
    except RefreshTokenReuseError as exc:
        clear_refresh_cookie(response, settings)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    except TokenError as exc:
        clear_refresh_cookie(response, settings)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    access_token, ttl = create_access_token(user.id, user.email, settings)
    set_refresh_cookie(response, new_raw_refresh, settings)
    return build_session_response(user, access_token, ttl)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> None:
    raw_cookie = request.cookies.get(settings.cookie_name)
    if raw_cookie:
        revoke_refresh_token_by_raw(db, raw_cookie)
    clear_refresh_cookie(response, settings)


@router.get("/me", response_model=UserSummary)
def get_me(user: User = Depends(get_current_user)) -> UserSummary:
    return UserSummary(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        created_at=user.created_at,
    )
