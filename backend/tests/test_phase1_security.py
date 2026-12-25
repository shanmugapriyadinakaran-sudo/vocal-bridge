from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.config import get_settings
from app.db import build_engine, get_db, init_db
from app.main import create_app
from app.models import EncryptedVaultItem, RefreshToken, User
from app.security.crypto import (
    decrypt_with_dek,
    encrypt_with_dek,
    generate_dek,
    unwrap_dek,
    wrap_dek,
)
from app.security.passwords import hash_password, verify_password
from sqlalchemy.orm import sessionmaker


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    kek = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    db_file = tmp_path / "test_phase1.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET_KEY", "test_jwt_secret_key_minimum_32_bytes_123456")
    monkeypatch.setenv("MASTER_KEK_B64", kek)
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("WEBAUTHN_RP_ID", "localhost")
    monkeypatch.setenv("WEBAUTHN_EXPECTED_ORIGINS", "https://localhost:5173,http://localhost:5173")

    get_settings.cache_clear()
    engine = build_engine(f"sqlite:///{db_file}")
    init_db(engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app, base_url="https://localhost:5173") as c:
        c.testing_session_factory = TestingSession  # type: ignore[attr-defined]
        yield c

    engine.dispose()
    get_settings.cache_clear()


def test_argon2id_and_aes256_dek_primitives() -> None:
    pw_hash = hash_password("assistive-correct-horse-99")
    assert pw_hash.startswith("$argon2id$")
    assert verify_password(pw_hash, "assistive-correct-horse-99")
    assert not verify_password(pw_hash, "wrong-password")

    kek = os.urandom(32)
    dek = generate_dek()
    wrapped = wrap_dek(dek, kek, "user-123")
    assert unwrap_dek(wrapped, kek, "user-123") == dek

    with pytest.raises(Exception):
        unwrap_dek(wrapped, kek, "user-999")  # AAD mismatch

    blob = encrypt_with_dek(b'{"token":"[HELP]"}', dek, "user-123", "gesture_prototype", "item-1")
    assert b"[HELP]" not in blob
    assert decrypt_with_dek(blob, dek, "user-123", "gesture_prototype", "item-1") == b'{"token":"[HELP]"}'


def test_password_auth_cookie_rotation_and_reuse_detection(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "Alex@Example.com",
            "display_name": "Alex",
            "password": "strong-passphrase-2026",
        },
    )
    assert reg.status_code == 201
    body = reg.json()
    assert body["token_type"] == "Bearer"
    assert body["user"]["email"] == "alex@example.com"
    access_1 = body["access_token"]

    set_cookie = reg.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "secure" in set_cookie
    assert "samesite=strict" in set_cookie

    cookie_1 = client.cookies.get("vb_refresh_token")
    assert cookie_1

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_1}"})
    assert me.status_code == 200
    assert me.json()["display_name"] == "Alex"

    # Rotate refresh token
    rot = client.post("/api/v1/auth/refresh")
    assert rot.status_code == 200
    cookie_2 = client.cookies.get("vb_refresh_token")
    assert cookie_2 and cookie_2 != cookie_1

    # Replay stale cookie_1 -> must trigger reuse detection and revoke family
    client.cookies.set("vb_refresh_token", cookie_1)
    replay = client.post("/api/v1/auth/refresh")
    assert replay.status_code == 401
    assert "reuse" in replay.json()["detail"].lower()

    # Even the newer cookie_2 in the same family must now be revoked
    client.cookies.set("vb_refresh_token", cookie_2)
    after_revoke = client.post("/api/v1/auth/refresh")
    assert after_revoke.status_code == 401

    # Re-login via Argon2id password
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "alex@example.com", "password": "strong-passphrase-2026"},
    )
    assert login.status_code == 200


def test_vault_per_user_aes256_encryption_at_rest(client: TestClient) -> None:
    r1 = client.post(
        "/api/v1/auth/register",
        json={"email": "u1@example.com", "display_name": "U1", "password": "passphrase-user-one"},
    )
    token1 = r1.json()["access_token"]

    created = client.post(
        "/api/v1/vault/items",
        headers={"Authorization": f"Bearer {token1}"},
        json={
            "item_type": "gesture_prototype",
            "label": "Urgent Tap",
            "payload": {"token": "[URGENT]", "secret_phrase": "medical-alert-vector"},
        },
    )
    assert created.status_code == 201
    item_id = created.json()["id"]

    # Inspect SQLite directly to verify plaintext is NOT stored unencrypted
    with client.testing_session_factory() as db:  # type: ignore[attr-defined]
        row = db.query(EncryptedVaultItem).filter(EncryptedVaultItem.id == item_id).first()
        assert row is not None
        assert b"medical-alert-vector" not in row.ciphertext
        assert b"[URGENT]" not in row.ciphertext

    listed = client.get("/api/v1/vault/items", headers={"Authorization": f"Bearer {token1}"})
    assert listed.status_code == 200
    assert listed.json()[0]["payload"]["secret_phrase"] == "medical-alert-vector"

    # Second user cannot read or delete first user's encrypted items
    r2 = client.post(
        "/api/v1/auth/register",
        json={"email": "u2@example.com", "display_name": "U2", "password": "passphrase-user-two"},
    )
    token2 = r2.json()["access_token"]
    assert client.get("/api/v1/vault/items", headers={"Authorization": f"Bearer {token2}"}).json() == []
    assert client.delete(
        f"/api/v1/vault/items/{item_id}", headers={"Authorization": f"Bearer {token2}"}
    ).status_code == 404


def test_webauthn_passkey_registration_and_login(client: TestClient) -> None:
    opts_resp = client.post(
        "/api/v1/auth/webauthn/register/options",
        json={"email": "passkey@example.com", "display_name": "Passkey User"},
    )
    assert opts_resp.status_code == 200
    challenge_id = opts_resp.json()["challenge_id"]
    options = opts_resp.json()["options"]

    # Construct a real WebAuthn ES256 (ECDSA P-256) credential response
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_nums = priv_key.public_key().public_numbers()
    cose_key = {
        1: 2,  # kty: EC2
        3: -7,  # alg: ES256
        -1: 1,  # crv: P-256
        -2: pub_nums.x.to_bytes(32, "big"),
        -3: pub_nums.y.to_bytes(32, "big"),
    }
    cose_bytes = cbor2.dumps(cose_key)
    cred_id = os.urandom(32)
    rp_id_hash = hashlib.sha256(b"localhost").digest()
    flags = 0x41  # UP (0x01) + AT (0x40)
    aaguid = b"\x00" * 16
    attested_cred_data = aaguid + struct.pack(">H", len(cred_id)) + cred_id + cose_bytes
    auth_data = rp_id_hash + struct.pack(">BI", flags, 1) + attested_cred_data
    attestation_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})

    client_data_reg = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": "https://localhost:5173",
        }
    ).encode("utf-8")

    verify_reg = client.post(
        "/api/v1/auth/webauthn/register/verify",
        json={
            "challenge_id": challenge_id,
            "label": "Hardware Key",
            "prf_enabled": True,
            "credential": {
                "id": _b64url(cred_id),
                "rawId": _b64url(cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": _b64url(client_data_reg),
                    "attestationObject": _b64url(attestation_obj),
                    "transports": ["internal"],
                },
            },
        },
    )
    assert verify_reg.status_code == 200
    assert verify_reg.json()["user"]["email"] == "passkey@example.com"

    # Now authenticate using the registered passkey
    login_opts = client.post(
        "/api/v1/auth/webauthn/login/options",
        json={"email": "passkey@example.com"},
    )
    assert login_opts.status_code == 200
    login_challenge_id = login_opts.json()["challenge_id"]
    login_challenge = login_opts.json()["options"]["challenge"]

    client_data_auth = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": login_challenge,
            "origin": "https://localhost:5173",
        }
    ).encode("utf-8")
    auth_data_login = rp_id_hash + struct.pack(">BI", 0x01, 2)
    signature = priv_key.sign(
        auth_data_login + hashlib.sha256(client_data_auth).digest(),
        ec.ECDSA(hashes.SHA256()),
    )

    verify_login = client.post(
        "/api/v1/auth/webauthn/login/verify",
        json={
            "challenge_id": login_challenge_id,
            "credential": {
                "id": _b64url(cred_id),
                "rawId": _b64url(cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": _b64url(client_data_auth),
                    "authenticatorData": _b64url(auth_data_login),
                    "signature": _b64url(signature),
                    "userHandle": None,
                },
            },
        },
    )
    assert verify_login.status_code == 200
    access_token = verify_login.json()["access_token"]

    creds_list = client.get(
        "/api/v1/auth/webauthn/credentials",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert creds_list.status_code == 200
    assert creds_list.json()[0]["sign_count"] == 2
    assert creds_list.json()[0]["prf_enabled"] is True
