from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import get_current_user, get_user_dek
from ..models import EncryptedVaultItem, User, new_uuid
from ..schemas import VaultItemCreateRequest, VaultItemResponse
from ..security.crypto import decrypt_with_dek, encrypt_with_dek

router = APIRouter(prefix="/api/v1/vault", tags=["vault"])


@router.get("/items", response_model=list[VaultItemResponse])
def list_vault_items(
    user: User = Depends(get_current_user),
    dek: bytes = Depends(get_user_dek),
    db: Session = Depends(get_db),
) -> list[VaultItemResponse]:
    rows = (
        db.query(EncryptedVaultItem)
        .filter(EncryptedVaultItem.user_id == user.id)
        .order_by(EncryptedVaultItem.created_at.desc())
        .all()
    )
    items: list[VaultItemResponse] = []
    for row in rows:
        plaintext = decrypt_with_dek(
            blob=row.ciphertext,
            dek=dek,
            user_id=user.id,
            item_type=row.item_type,
            item_id=row.id,
        )
        items.append(
            VaultItemResponse(
                id=row.id,
                item_type=row.item_type,  # type: ignore[arg-type]
                label=row.label,
                payload=json.loads(plaintext.decode("utf-8")),
                ciphertext_preview_hex=row.ciphertext[:24].hex(),
                created_at=row.created_at,
                updated_at=row.updated_at,
            )
        )
    return items


@router.post(
    "/items",
    response_model=VaultItemResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_vault_item(
    body: VaultItemCreateRequest,
    user: User = Depends(get_current_user),
    dek: bytes = Depends(get_user_dek),
    db: Session = Depends(get_db),
) -> VaultItemResponse:
    item_id = new_uuid()
    plaintext = json.dumps(body.payload, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    ciphertext = encrypt_with_dek(
        plaintext=plaintext,
        dek=dek,
        user_id=user.id,
        item_type=body.item_type,
        item_id=item_id,
    )
    row = EncryptedVaultItem(
        id=item_id,
        user_id=user.id,
        item_type=body.item_type,
        label=body.label.strip(),
        ciphertext=ciphertext,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return VaultItemResponse(
        id=row.id,
        item_type=row.item_type,  # type: ignore[arg-type]
        label=row.label,
        payload=body.payload,
        ciphertext_preview_hex=row.ciphertext[:24].hex(),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@router.delete("/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vault_item(
    item_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    row = (
        db.query(EncryptedVaultItem)
        .filter(
            EncryptedVaultItem.id == item_id,
            EncryptedVaultItem.user_id == user.id,
        )
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vault item not found.",
        )
    db.delete(row)
    db.commit()
