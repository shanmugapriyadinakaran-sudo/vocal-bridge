from __future__ import annotations

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12
KEY_LEN = 32


def generate_dek() -> bytes:
    """Generate a random 256-bit Data Encryption Key (DEK)."""
    return os.urandom(KEY_LEN)


def _dek_aad(user_id: str) -> bytes:
    return f"vocalbridge:user:{user_id}:dek:v1".encode("utf-8")


def _item_aad(user_id: str, item_type: str, item_id: str) -> bytes:
    return f"vocalbridge:user:{user_id}:{item_type}:{item_id}:v1".encode("utf-8")


def wrap_dek(dek: bytes, master_kek: bytes, user_id: str) -> bytes:
    """Wrap a user DEK using the backend AES-256-GCM Master Key Encryption Key."""
    if len(dek) != KEY_LEN:
        raise ValueError("DEK must be 32 bytes.")
    if len(master_kek) != KEY_LEN:
        raise ValueError("Master KEK must be 32 bytes.")
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(master_kek).encrypt(nonce, dek, _dek_aad(user_id))
    return nonce + ct


def unwrap_dek(wrapped_dek: bytes, master_kek: bytes, user_id: str) -> bytes:
    """Unwrap a user DEK using the backend AES-256-GCM Master Key Encryption Key."""
    if len(master_kek) != KEY_LEN:
        raise ValueError("Master KEK must be 32 bytes.")
    if len(wrapped_dek) <= NONCE_LEN:
        raise ValueError("Corrupted wrapped DEK payload.")
    nonce = wrapped_dek[:NONCE_LEN]
    ct = wrapped_dek[NONCE_LEN:]
    return AESGCM(master_kek).decrypt(nonce, ct, _dek_aad(user_id))


def encrypt_with_dek(
    plaintext: bytes, dek: bytes, user_id: str, item_type: str, item_id: str
) -> bytes:
    """Encrypt prototype or voice embedding bytes with the user's 256-bit DEK."""
    if len(dek) != KEY_LEN:
        raise ValueError("DEK must be 32 bytes.")
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(dek).encrypt(nonce, plaintext, _item_aad(user_id, item_type, item_id))
    return nonce + ct


def decrypt_with_dek(
    blob: bytes, dek: bytes, user_id: str, item_type: str, item_id: str
) -> bytes:
    """Decrypt prototype or voice embedding bytes with the user's 256-bit DEK."""
    if len(dek) != KEY_LEN:
        raise ValueError("DEK must be 32 bytes.")
    if len(blob) <= NONCE_LEN:
        raise ValueError("Corrupted encrypted vault blob.")
    nonce = blob[:NONCE_LEN]
    ct = blob[NONCE_LEN:]
    return AESGCM(dek).decrypt(nonce, ct, _item_aad(user_id, item_type, item_id))
