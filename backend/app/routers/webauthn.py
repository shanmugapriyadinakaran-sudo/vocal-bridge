from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from ..config import Settings, get_settings
from ..db import get_db
from ..deps import get_current_user
from ..models import User, WebAuthnChallenge, WebAuthnCredential, new_uuid, utcnow
from ..schemas import (
    AuthSessionResponse,
    PasskeyLoginOptionsRequest,
    PasskeyLoginOptionsResponse,
    PasskeyLoginVerifyRequest,
    PasskeyRegisterOptionsRequest,
    PasskeyRegisterOptionsResponse,
    PasskeyRegisterVerifyRequest,
    PasskeySummary,
)
from ..security.crypto import generate_dek, wrap_dek
from ..security.tokens import (
    TokenError,
    create_access_token,
    decode_access_token,
    ensure_utc,
    issue_refresh_token,
)
from .auth import build_session_response, set_refresh_cookie

router = APIRouter(prefix="/api/v1/auth/webauthn", tags=["webauthn"])

_optional_bearer = HTTPBearer(auto_error=False)
CHALLENGE_TTL_SECONDS = 300


def _get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User | None:
    if credentials is None or credentials.scheme.lower() != "bearer":
        return None
    try:
        payload = decode_access_token(credentials.credentials, settings)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    return db.query(User).filter(User.id == payload["sub"]).first()


def _parse_transports(transports_json: str) -> list[AuthenticatorTransport] | None:
    try:
        raw = json.loads(transports_json)
    except Exception:
        return None
    if not isinstance(raw, list) or not raw:
        return None
    parsed: list[AuthenticatorTransport] = []
    for item in raw:
        try:
            parsed.append(AuthenticatorTransport(item))
        except ValueError:
            continue
    return parsed or None


def _consume_challenge(
    db: Session, challenge_id: str, expected_flow: str
) -> WebAuthnChallenge:
    row = (
        db.query(WebAuthnChallenge)
        .filter(
            WebAuthnChallenge.id == challenge_id,
            WebAuthnChallenge.flow == expected_flow,
        )
        .first()
    )
    if row is None or row.consumed_at is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or already-consumed WebAuthn challenge.",
        )
    now = utcnow()
    if ensure_utc(row.expires_at) <= now:
        row.consumed_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="WebAuthn challenge expired.",
        )
    row.consumed_at = now
    db.flush()
    return row


@router.post("/register/options", response_model=PasskeyRegisterOptionsResponse)
def webauthn_register_options(
    body: PasskeyRegisterOptionsRequest,
    current_user: User | None = Depends(_get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PasskeyRegisterOptionsResponse:
    exclude_credentials: list[PublicKeyCredentialDescriptor] = []
    if current_user is not None:
        user_id_bytes = current_user.id.encode("utf-8")
        user_name = current_user.email
        display_name = current_user.display_name
        existing_creds = (
            db.query(WebAuthnCredential)
            .filter(WebAuthnCredential.user_id == current_user.id)
            .all()
        )
        exclude_credentials = [
            PublicKeyCredentialDescriptor(
                id=c.credential_id,
                transports=_parse_transports(c.transports_json),
            )
            for c in existing_creds
        ]
        target_user_id: str | None = current_user.id
        target_email = current_user.email
    else:
        if not body.email or not body.display_name:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Email and display_name are required when registering a new passkey account.",
            )
        target_email = body.email.strip().lower()
        existing_user = db.query(User).filter(User.email == target_email).first()
        if existing_user is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Account already exists. Sign in first to attach an additional passkey.",
            )
        display_name = body.display_name.strip()
        target_user_id = None
        user_name = target_email
        user_id_bytes = new_uuid().encode("utf-8")

    options = generate_registration_options(
        rp_id=settings.webauthn_rp_id,
        rp_name=settings.webauthn_rp_name,
        user_id=user_id_bytes,
        user_name=user_name,
        user_display_name=display_name,
        exclude_credentials=exclude_credentials or None,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )

    challenge_row = WebAuthnChallenge(
        challenge=options.challenge,
        flow="register",
        user_id=target_user_id,
        email=target_email,
        display_name=display_name,
        expires_at=utcnow() + timedelta(seconds=CHALLENGE_TTL_SECONDS),
    )
    db.add(challenge_row)
    db.commit()

    return PasskeyRegisterOptionsResponse(
        challenge_id=challenge_row.id,
        options=json.loads(options_to_json(options)),
    )


@router.post("/register/verify", response_model=AuthSessionResponse)
def webauthn_register_verify(
    body: PasskeyRegisterVerifyRequest,
    response: Response,
    current_user: User | None = Depends(_get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    challenge_row = _consume_challenge(db, body.challenge_id, "register")

    if challenge_row.user_id is not None:
        if current_user is None or current_user.id != challenge_row.user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated session required to verify passkey attachment.",
            )

    try:
        verified = verify_registration_response(
            credential=body.credential,
            expected_challenge=challenge_row.challenge,
            expected_rp_id=settings.webauthn_rp_id,
            expected_origin=settings.webauthn_origin_list(),
            require_user_verification=False,
        )
    except Exception as exc:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Passkey registration verification failed: {exc}",
        ) from exc

    if challenge_row.user_id is not None:
        user = db.query(User).filter(User.id == challenge_row.user_id).first()
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    else:
        existing_user = db.query(User).filter(User.email == challenge_row.email).first()
        if existing_user is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Account already exists.",
            )
        user_id = new_uuid()
        dek = generate_dek()
        wrapped_dek = wrap_dek(dek, settings.master_kek_bytes(), user_id)
        user = User(
            id=user_id,
            email=challenge_row.email or "",
            display_name=challenge_row.display_name or "VocalBridge User",
            password_hash=None,
            wrapped_dek=wrapped_dek,
        )
        db.add(user)
        db.flush()

    duplicate_cred = (
        db.query(WebAuthnCredential)
        .filter(WebAuthnCredential.credential_id == verified.credential_id)
        .first()
    )
    if duplicate_cred is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This passkey credential is already registered.",
        )

    transports = (
        body.credential.get("response", {}).get("transports")
        if isinstance(body.credential.get("response"), dict)
        else None
    )
    cred_row = WebAuthnCredential(
        user_id=user.id,
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        transports_json=json.dumps(transports if isinstance(transports, list) else []),
        label=body.label.strip(),
        prf_enabled=body.prf_enabled,
    )
    db.add(cred_row)
    raw_refresh, _ = issue_refresh_token(db=db, user_id=user.id, settings=settings)
    db.commit()
    db.refresh(user)

    access_token, ttl = create_access_token(user.id, user.email, settings)
    set_refresh_cookie(response, raw_refresh, settings)
    return build_session_response(user, access_token, ttl)


@router.post("/login/options", response_model=PasskeyLoginOptionsResponse)
def webauthn_login_options(
    body: PasskeyLoginOptionsRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PasskeyLoginOptionsResponse:
    allow_credentials: list[PublicKeyCredentialDescriptor] | None = None
    target_user_id: str | None = None
    target_email: str | None = None

    if body.email:
        target_email = body.email.strip().lower()
        user = db.query(User).filter(User.email == target_email).first()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No account found for that email.",
            )
        target_user_id = user.id
        creds = (
            db.query(WebAuthnCredential)
            .filter(WebAuthnCredential.user_id == user.id)
            .all()
        )
        if not creds:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No passkeys are enrolled for this account.",
            )
        allow_credentials = [
            PublicKeyCredentialDescriptor(
                id=c.credential_id,
                transports=_parse_transports(c.transports_json),
            )
            for c in creds
        ]

    options = generate_authentication_options(
        rp_id=settings.webauthn_rp_id,
        allow_credentials=allow_credentials,
        user_verification=UserVerificationRequirement.PREFERRED,
    )

    challenge_row = WebAuthnChallenge(
        challenge=options.challenge,
        flow="authenticate",
        user_id=target_user_id,
        email=target_email,
        expires_at=utcnow() + timedelta(seconds=CHALLENGE_TTL_SECONDS),
    )
    db.add(challenge_row)
    db.commit()

    return PasskeyLoginOptionsResponse(
        challenge_id=challenge_row.id,
        options=json.loads(options_to_json(options)),
    )


@router.post("/login/verify", response_model=AuthSessionResponse)
def webauthn_login_verify(
    body: PasskeyLoginVerifyRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    challenge_row = _consume_challenge(db, body.challenge_id, "authenticate")

    raw_id_str = body.credential.get("rawId") or body.credential.get("id")
    if not isinstance(raw_id_str, str) or not raw_id_str:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing credential identifier.",
        )

    try:
        credential_id_bytes = base64url_to_bytes(raw_id_str)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed credential rawId.",
        ) from exc

    cred_row = (
        db.query(WebAuthnCredential)
        .filter(WebAuthnCredential.credential_id == credential_id_bytes)
        .first()
    )
    if cred_row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unrecognized passkey credential.",
        )

    if challenge_row.user_id is not None and cred_row.user_id != challenge_row.user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey does not belong to the requested account.",
        )

    try:
        verified = verify_authentication_response(
            credential=body.credential,
            expected_challenge=challenge_row.challenge,
            expected_rp_id=settings.webauthn_rp_id,
            expected_origin=settings.webauthn_origin_list(),
            credential_public_key=cred_row.public_key,
            credential_current_sign_count=cred_row.sign_count,
            require_user_verification=False,
        )
    except Exception as exc:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Passkey verification failed: {exc}",
        ) from exc

    user = db.query(User).filter(User.id == cred_row.user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")

    cred_row.sign_count = verified.new_sign_count
    cred_row.last_used_at = utcnow()
    raw_refresh, _ = issue_refresh_token(db=db, user_id=user.id, settings=settings)
    db.commit()

    access_token, ttl = create_access_token(user.id, user.email, settings)
    set_refresh_cookie(response, raw_refresh, settings)
    return build_session_response(user, access_token, ttl)


@router.get("/credentials", response_model=list[PasskeySummary])
def list_user_passkeys(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[PasskeySummary]:
    rows = (
        db.query(WebAuthnCredential)
        .filter(WebAuthnCredential.user_id == user.id)
        .order_by(WebAuthnCredential.created_at.desc())
        .all()
    )
    return [
        PasskeySummary(
            id=r.id,
            label=r.label,
            prf_enabled=r.prf_enabled,
            sign_count=r.sign_count,
            created_at=r.created_at,
            last_used_at=r.last_used_at,
        )
        for r in rows
    ]


@router.delete("/credentials/{cred_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user_passkey(
    cred_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    rows = (
        db.query(WebAuthnCredential)
        .filter(WebAuthnCredential.user_id == user.id)
        .all()
    )
    target = next((r for r in rows if r.id == cred_id), None)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey not found.",
        )
    if user.password_hash is None and len(rows) <= 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your only passkey without a password set.",
        )
    db.delete(target)
    db.commit()
