import { openVaultDatabase, type KeySourceMode } from './localKeyManager';

export type LocalRecordKind = 'gesture_prototype' | 'voice_embedding';

export interface EncryptedLocalRecordMetadata {
  compositeKey: string;
  recordId: string;
  userId: string;
  kind: LocalRecordKind;
  label: string;
  keyMode: KeySourceMode;
  ciphertextHexPreview: string;
  updatedAt: number;
}

interface StoredEncryptedRecord extends EncryptedLocalRecordMetadata {
  iv: Uint8Array;
  ciphertext: ArrayBuffer;
}

const STORE_RECORDS = 'encrypted_records';

function buildCompositeKey(userId: string, kind: LocalRecordKind, recordId: string): string {
  return `${userId}:${kind}:${recordId}`;
}

function buildAad(userId: string, kind: LocalRecordKind, recordId: string): BufferSource {
  return new TextEncoder().encode(`vocalbridge:idb:${userId}:${kind}:${recordId}:v1`);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function putEncryptedLocalRecord<T>(
  key: CryptoKey,
  keyMode: KeySourceMode,
  userId: string,
  kind: LocalRecordKind,
  recordId: string,
  label: string,
  payload: T
): Promise<EncryptedLocalRecordMetadata> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: buildAad(userId, kind, recordId),
    },
    key,
    plaintext
  );

  const preview = bytesToHex(new Uint8Array(ciphertext).slice(0, 16));
  const record: StoredEncryptedRecord = {
    compositeKey: buildCompositeKey(userId, kind, recordId),
    recordId,
    userId,
    kind,
    label,
    keyMode,
    ciphertextHexPreview: preview,
    updatedAt: Date.now(),
    iv,
    ciphertext,
  };

  const db = await openVaultDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      tx.objectStore(STORE_RECORDS).put(record);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Failed to store encrypted record.'));
    });
  } finally {
    db.close();
  }

  return {
    compositeKey: record.compositeKey,
    recordId: record.recordId,
    userId: record.userId,
    kind: record.kind,
    label: record.label,
    keyMode: record.keyMode,
    ciphertextHexPreview: record.ciphertextHexPreview,
    updatedAt: record.updatedAt,
  };
}

export async function getEncryptedLocalRecord<T>(
  key: CryptoKey,
  userId: string,
  kind: LocalRecordKind,
  recordId: string
): Promise<T | null> {
  const compositeKey = buildCompositeKey(userId, kind, recordId);
  const db = await openVaultDatabase();
  let stored: StoredEncryptedRecord | undefined;
  try {
    stored = await new Promise<StoredEncryptedRecord | undefined>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readonly');
      const req = tx.objectStore(STORE_RECORDS).get(compositeKey);
      req.onsuccess = () => resolve(req.result as StoredEncryptedRecord | undefined);
      req.onerror = () => reject(req.error ?? new Error('Failed to read encrypted record.'));
    });
  } finally {
    db.close();
  }

  if (!stored) {
    return null;
  }

  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(stored.iv),
      additionalData: buildAad(userId, kind, recordId),
    },
    key,
    stored.ciphertext
  );

  return JSON.parse(new TextDecoder().decode(plaintext)) as T;
}

export async function listEncryptedLocalRecords(
  userId: string
): Promise<EncryptedLocalRecordMetadata[]> {
  const db = await openVaultDatabase();
  try {
    const rows = await new Promise<StoredEncryptedRecord[]>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readonly');
      const idx = tx.objectStore(STORE_RECORDS).index('by_user');
      const req = idx.getAll(userId);
      req.onsuccess = () => resolve((req.result as StoredEncryptedRecord[]) ?? []);
      req.onerror = () => reject(req.error ?? new Error('Failed to list encrypted records.'));
    });
    return rows
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .map((r) => ({
        compositeKey: r.compositeKey,
        recordId: r.recordId,
        userId: r.userId,
        kind: r.kind,
        label: r.label,
        keyMode: r.keyMode,
        ciphertextHexPreview: r.ciphertextHexPreview,
        updatedAt: r.updatedAt,
      }));
  } finally {
    db.close();
  }
}

export async function deleteEncryptedLocalRecord(
  userId: string,
  kind: LocalRecordKind,
  recordId: string
): Promise<void> {
  const compositeKey = buildCompositeKey(userId, kind, recordId);
  const db = await openVaultDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      tx.objectStore(STORE_RECORDS).delete(compositeKey);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Failed to delete encrypted record.'));
    });
  } finally {
    db.close();
  }
}
