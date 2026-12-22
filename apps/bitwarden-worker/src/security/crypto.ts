import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqualStrings,
  decryptAesGcm,
  decryptAesGcmWithKey,
  encryptAesGcmWithKey,
  randomBytes,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';

// Cloudflare Workers Web Crypto PBKDF2 cap is 100,000 iterations.
const SERVER_PBKDF2_ITERATIONS = 100_000;
const DEFAULT_KEY_ID = 'k1';
const HKDF_SALT = utf8ToBytes('hugo-bw:hkdf:v2');
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });
const purposeKeyCache = new WeakMap<ServerKeyring, Map<string, CryptoKey>>();

export type EncryptionPurpose =
  | 'sheet'
  | 'oauth-rt'
  | 'oauth-cs'
  | 'oauth-state'
  | 'oauth-pkce'
  | 'google-at'
  | 'totp'
  | 'regcode';

export interface ServerKeyring {
  activeId: string;
  keys: Map<string, Uint8Array>;
}

export type ServerEncKeyInput = string | ServerKeyring;

export function generateUuid(): string {
  return crypto.randomUUID();
}

export function generateRandomToken(byteLength = 32): string {
  return bytesToBase64Url(randomBytes(byteLength));
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    toBufferSource(utf8ToBytes(input)),
  );
  return bytesToBase64Url(new Uint8Array(digest));
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    toBufferSource(utf8ToBytes(input)),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function hashMasterPasswordServer(
  clientMasterPasswordHash: string,
  salt: string,
): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    toBufferSource(utf8ToBytes(clientMasterPasswordHash)),
    'PBKDF2',
    false,
    ['deriveBits'],
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toBufferSource(utf8ToBytes(`hugo-bw:pw:v1:${salt}`)),
      iterations: SERVER_PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    256,
  );

  return bytesToBase64Url(new Uint8Array(bits));
}

export async function verifyMasterPasswordServer(
  clientMasterPasswordHash: string,
  salt: string,
  expectedHash: string,
): Promise<boolean> {
  const actualHash = await hashMasterPasswordServer(clientMasterPasswordHash, salt);
  return constantTimeEqualStrings(actualHash, expectedHash);
}

export function decodeServerEncKeyBytes(rawKey: string): Uint8Array {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new Error('SERVER_ENC_KEY is missing');
  }
  const bytes =
    trimmed.includes('-') || trimmed.includes('_')
      ? base64UrlToBytes(trimmed)
      : base64ToBytes(trimmed);

  if (bytes.byteLength !== 32) {
    throw new Error(`SERVER_ENC_KEY must decode to 32 bytes (got ${bytes.byteLength})`);
  }
  return bytes;
}

export function parseServerKeyring(
  primaryKey: string,
  primaryKeyId = DEFAULT_KEY_ID,
  previousKeysCsv?: string,
): ServerKeyring {
  const activeId = (primaryKeyId || DEFAULT_KEY_ID).trim();
  if (!/^[a-zA-Z0-9_-]{1,16}$/.test(activeId)) {
    throw new Error('SERVER_ENC_KEY_ID must be 1..16 alphanumeric/_/- characters');
  }
  const keys = new Map<string, Uint8Array>();
  keys.set(activeId, decodeServerEncKeyBytes(primaryKey));

  if (previousKeysCsv?.trim()) {
    for (const entry of previousKeysCsv.split(',')) {
      const trimmed = entry.trim();
      if (!trimmed) continue;
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx <= 0) {
        throw new Error(
          'SERVER_ENC_KEY_PREVIOUS entries must follow <keyId>:<base64Key> format',
        );
      }
      const kid = trimmed.slice(0, colonIdx).trim();
      const raw = trimmed.slice(colonIdx + 1).trim();
      if (!/^[a-zA-Z0-9_-]{1,16}$/.test(kid)) {
        throw new Error(`Invalid previous keyId: ${kid}`);
      }
      if (keys.has(kid)) {
        throw new Error(`Duplicate keyId in keyring: ${kid}`);
      }
      keys.set(kid, decodeServerEncKeyBytes(raw));
    }
  }

  return { activeId, keys };
}

function resolveKeyring(input: ServerEncKeyInput): ServerKeyring {
  return typeof input === 'string' ? parseServerKeyring(input) : input;
}

function derivePurposeKey(masterKey: Uint8Array, purpose: EncryptionPurpose): Uint8Array {
  return hkdf(sha256, masterKey, HKDF_SALT, utf8ToBytes(`purpose:${purpose}`), 32);
}

async function getCachedPurposeCryptoKey(
  keyring: ServerKeyring,
  kid: string,
  purpose: EncryptionPurpose,
  usage: KeyUsage,
  cacheable: boolean,
): Promise<CryptoKey> {
  const cacheKey = `${kid}:${purpose}:${usage}`;
  if (cacheable) {
    const existingMap = purposeKeyCache.get(keyring);
    const hit = existingMap?.get(cacheKey);
    if (hit) return hit;
  }

  const masterKey = keyring.keys.get(kid);
  if (!masterKey) {
    throw new Error(`Unknown encryption key version: ${kid}`);
  }
  const derivedKey = derivePurposeKey(masterKey, purpose);
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      'raw',
      toBufferSource(derivedKey),
      { name: 'AES-GCM', length: 256 },
      false,
      [usage],
    );
  } finally {
    derivedKey.fill(0);
  }

  if (cacheable) {
    let map = purposeKeyCache.get(keyring);
    if (!map) {
      map = new Map<string, CryptoKey>();
      purposeKeyCache.set(keyring, map);
    }
    map.set(cacheKey, cryptoKey);
  }
  return cryptoKey;
}

export function isEncryptedEnvelope(value: string): boolean {
  return value.startsWith('v2.gcm.') || value.startsWith('v1.gcm.');
}

/**
 * Encrypts plaintext at rest using key-versioned `v2.gcm.<kid>.<iv>.<ct>` format
 * and HKDF purpose separation. Caches derived CryptoKey per ServerKeyring instance.
 */
export async function encryptAtRest(
  keyInput: ServerEncKeyInput,
  plaintext: string,
  aad: string,
  purpose: EncryptionPurpose = 'sheet',
): Promise<string> {
  const cacheable = typeof keyInput !== 'string';
  const keyring = resolveKeyring(keyInput);
  if (!keyring.keys.has(keyring.activeId)) {
    throw new Error(`Missing active encryption key '${keyring.activeId}'`);
  }
  const cryptoKey = await getCachedPurposeCryptoKey(
    keyring,
    keyring.activeId,
    purpose,
    'encrypt',
    cacheable,
  );
  const v1 = await encryptAesGcmWithKey(cryptoKey, utf8ToBytes(plaintext), aad);
  return `v2.gcm.${keyring.activeId}.${v1.slice('v1.gcm.'.length)}`;
}

/**
 * Decrypts `v2.gcm.<kid>.<iv>.<ct>` (HKDF purpose-separated) or legacy `v1.gcm.<iv>.<ct>`.
 * Never falls back to plaintext. Caches derived CryptoKey per ServerKeyring instance.
 */
export async function decryptAtRest(
  keyInput: ServerEncKeyInput,
  ciphertext: string,
  aad: string,
  purpose: EncryptionPurpose = 'sheet',
): Promise<string> {
  if (typeof ciphertext !== 'string' || !ciphertext) {
    throw new Error('Ciphertext must be a non-empty string');
  }
  const cacheable = typeof keyInput !== 'string';
  const keyring = resolveKeyring(keyInput);

  if (ciphertext.startsWith('v2.gcm.')) {
    const parts = ciphertext.split('.');
    if (parts.length !== 5 || parts[0] !== 'v2' || parts[1] !== 'gcm') {
      throw new Error('Malformed v2 ciphertext envelope');
    }
    const kid = parts[2]!;
    const ivB64 = parts[3]!;
    const ctB64 = parts[4]!;
    if (!kid || !ivB64 || !ctB64) {
      throw new Error('Malformed v2 ciphertext envelope components');
    }
    const cryptoKey = await getCachedPurposeCryptoKey(
      keyring,
      kid,
      purpose,
      'decrypt',
      cacheable,
    );
    const decrypted = await decryptAesGcmWithKey(cryptoKey, `v1.gcm.${ivB64}.${ctB64}`, aad);
    return utf8Decoder.decode(decrypted);
  }

  if (ciphertext.startsWith('v1.gcm.')) {
    let lastError: unknown;
    for (const masterKey of keyring.keys.values()) {
      try {
        const decrypted = await decryptAesGcm(masterKey, ciphertext, aad);
        return utf8Decoder.decode(decrypted);
      } catch (err) {
        lastError = err;
      }
    }
    throw lastError instanceof Error
      ? lastError
      : new Error('Decryption failed for v1 ciphertext');
  }

  throw new Error('Unsupported or plaintext ciphertext envelope');
}
