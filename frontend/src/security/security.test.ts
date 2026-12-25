import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import {
  getEncryptedLocalRecord,
  listEncryptedLocalRecords,
  putEncryptedLocalRecord,
} from './encryptedDb';
import {
  deriveKeyFromPrfOutput,
  deriveKeyFromRecoverySecret,
  getOrCreateDeviceKey,
} from './localKeyManager';
import {
  clearMemorySession,
  getAccessToken,
  setMemorySession,
  verifyNoTokensInWebStorage,
} from './memoryAuth';

describe('Phase 1 client security core', () => {
  it('stores JWT strictly in memory and leaves Web Storage clean', () => {
    localStorage.clear();
    sessionStorage.clear();
    setMemorySession('eyJhbGciOiJIUzI1NiJ9.payload.sig', 300, {
      id: 'user-1',
      email: 'alex@example.com',
      display_name: 'Alex',
      created_at: new Date().toISOString(),
    });
    expect(getAccessToken()).toBe('eyJhbGciOiJIUzI1NiJ9.payload.sig');
    expect(verifyNoTokensInWebStorage()).toBe(true);
    clearMemorySession();
    expect(getAccessToken()).toBeNull();
  });

  it('encrypts and decrypts IndexedDB prototypes with a non-extractable device key', async () => {
    const key = await getOrCreateDeviceKey('user-device-1');
    expect(key.extractable).toBe(false);

    await putEncryptedLocalRecord(
      key,
      'device',
      'user-device-1',
      'gesture_prototype',
      'help-1',
      '[HELP] Prototype',
      { token: '[HELP]', frames: [[0.1, 0.2]] }
    );

    const rows = await listEncryptedLocalRecords('user-device-1');
    expect(rows.length).toBe(1);
    expect(rows[0].ciphertextHexPreview.length).toBeGreaterThan(8);

    const decrypted = await getEncryptedLocalRecord<{ token: string; frames: number[][] }>(
      key,
      'user-device-1',
      'gesture_prototype',
      'help-1'
    );
    expect(decrypted).toEqual({ token: '[HELP]', frames: [[0.1, 0.2]] });

    const wrongKey = await getOrCreateDeviceKey('user-device-2');
    await expect(
      getEncryptedLocalRecord(wrongKey, 'user-device-1', 'gesture_prototype', 'help-1')
    ).rejects.toThrow();
  });

  it('supports WebAuthn PRF HKDF and recovery secret PBKDF2 key derivation', async () => {
    const prfBytes = crypto.getRandomValues(new Uint8Array(32)).buffer;
    const prfKey = await deriveKeyFromPrfOutput(prfBytes, 'user-prf');
    expect(prfKey.extractable).toBe(false);

    await putEncryptedLocalRecord(
      prfKey,
      'prf',
      'user-prf',
      'voice_embedding',
      'voice-1',
      'User Voice Embedding',
      { speakerEmbedding: [0.25, -0.5, 0.75] }
    );
    const out = await getEncryptedLocalRecord<{ speakerEmbedding: number[] }>(
      prfKey,
      'user-prf',
      'voice_embedding',
      'voice-1'
    );
    expect(out?.speakerEmbedding).toEqual([0.25, -0.5, 0.75]);

    const recKey1 = await deriveKeyFromRecoverySecret('my-recovery-secret-123', 'user-rec');
    await putEncryptedLocalRecord(
      recKey1,
      'recovery',
      'user-rec',
      'gesture_prototype',
      'pain-1',
      '[PAIN] Prototype',
      { token: '[PAIN]' }
    );

    const recKey2 = await deriveKeyFromRecoverySecret('my-recovery-secret-123', 'user-rec');
    const recOut = await getEncryptedLocalRecord<{ token: string }>(
      recKey2,
      'user-rec',
      'gesture_prototype',
      'pain-1'
    );
    expect(recOut?.token).toBe('[PAIN]');
  });
});
