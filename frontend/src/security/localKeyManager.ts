/**
 * Client-side encryption key management for offline IndexedDB storage.
 * Never assumes WebAuthn automatically provides an encryption key:
 * supports (1) non-extractable Web Crypto device key, (2) WebAuthn PRF HKDF key,
 * or (3) user recovery secret via PBKDF2-SHA256.
 */

export type KeySourceMode = 'device' | 'prf' | 'recovery';

const DB_NAME = 'vocalbridge_vault_v1';
const DB_VERSION = 1;
const STORE_DEVICE_KEYS = 'device_keys';
const STORE_RECOVERY_SALTS = 'recovery_salts';
const STORE_RECORDS = 'encrypted_records';

export function openVaultDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_DEVICE_KEYS)) {
        db.createObjectStore(STORE_DEVICE_KEYS, { keyPath: 'userId' });
      }
      if (!db.objectStoreNames.contains(STORE_RECOVERY_SALTS)) {
        db.createObjectStore(STORE_RECOVERY_SALTS, { keyPath: 'userId' });
      }
      if (!db.objectStoreNames.contains(STORE_RECORDS)) {
        const store = db.createObjectStore(STORE_RECORDS, { keyPath: 'compositeKey' });
        store.createIndex('by_user', 'userId', { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB vault.'));
  });
}

function idbGet<T>(db: IDBDatabase, storeName: string, key: IDBValidKey): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error ?? new Error(`IndexedDB read failed on ${storeName}`));
  });
}

function idbPut(db: IDBDatabase, storeName: string, value: unknown): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(value);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error(`IndexedDB write failed on ${storeName}`));
  });
}

/**
 * Retrieve or create a non-extractable AES-GCM-256 CryptoKey persisted as a
 * structured-cloned CryptoKey object inside IndexedDB.
 */
export async function getOrCreateDeviceKey(userId: string): Promise<CryptoKey> {
  const db = await openVaultDatabase();
  try {
    const existing = await idbGet<{ userId: string; key: CryptoKey }>(
      db,
      STORE_DEVICE_KEYS,
      userId
    );
    if (existing?.key) {
      return existing.key;
    }

    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['encrypt', 'decrypt']
    );
    await idbPut(db, STORE_DEVICE_KEYS, { userId, key, createdAt: Date.now() });
    return key;
  } finally {
    db.close();
  }
}

/**
 * Derive a non-extractable AES-GCM-256 key from WebAuthn PRF extension output.
 */
export async function deriveKeyFromPrfOutput(
  prfOutput: ArrayBuffer,
  userId: string
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  const enc = new TextEncoder();
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(`vocalbridge:prf:${userId}`),
      info: enc.encode('vocalbridge:offline-vault:aes-gcm-256:v1'),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Derive a non-extractable AES-GCM-256 key from a user recovery passphrase using
 * PBKDF2-SHA256 (310,000 iterations) and a per-user random salt stored in IndexedDB.
 */
export async function deriveKeyFromRecoverySecret(
  secret: string,
  userId: string
): Promise<CryptoKey> {
  if (secret.trim().length < 8) {
    throw new Error('Recovery secret must be at least 8 characters.');
  }
  const db = await openVaultDatabase();
  let salt: Uint8Array;
  try {
    const existing = await idbGet<{ userId: string; salt: Uint8Array }>(
      db,
      STORE_RECOVERY_SALTS,
      userId
    );
    if (existing?.salt) {
      salt = new Uint8Array(existing.salt);
    } else {
      salt = crypto.getRandomValues(new Uint8Array(16));
      await idbPut(db, STORE_RECOVERY_SALTS, { userId, salt });
    }
  } finally {
    db.close();
  }

  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      iterations: 310_000,
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
