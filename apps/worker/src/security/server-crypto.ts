import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqualStrings,
  decryptAesGcm,
  encryptAesGcm,
  randomBytes,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
import type { WorkerEnv } from '../types.js';

// Cloudflare Workers Web Crypto PBKDF2 supports up to 100,000 iterations.
const SERVER_PBKDF2_ITERATIONS = 100_000;
const DEFAULT_KEY_ID = 'k1';
const HKDF_SALT = utf8ToBytes('hugo-pass:hkdf:v2');

export type WorkerEncryptionPurpose = 'meta' | 'auth' | 'totp' | 'google-at';

export interface ServerKeyring {
  activeId: string;
  keys: Map<string, Uint8Array>;
}

export type ServerEncKeyInput = string | ServerKeyring;

export class WorkerSecretConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkerSecretConfigError';
  }
}

const WEAK_PATTERNS = [
  /^replace-with/i,
  /^changeme/i,
  /^placeholder/i,
  /^example/i,
  /^default[-_]?secret/i,
];

function isWeakSecret(value: string): boolean {
  const trimmed = value.trim();
  const bytes = new TextEncoder().encode(trimmed);
  if (bytes.byteLength < 32) return true;
  if (new Set(trimmed).size < 10) return true;
  return WEAK_PATTERNS.some((re) => re.test(trimmed));
}

export function generateRandomToken(byteLength = 32): string {
  return bytesToBase64Url(randomBytes(byteLength));
}

export function generateServerSalt(): string {
  return bytesToBase64Url(randomBytes(16));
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

export async function hashClientAuthProof(
  clientAuthProof: string,
  serverSalt: string,
): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    toBufferSource(utf8ToBytes(clientAuthProof)),
    'PBKDF2',
    false,
    ['deriveBits'],
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toBufferSource(utf8ToBytes(`hugo-pass:server-auth:v1:${serverSalt}`)),
      iterations: SERVER_PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    256,
  );

  return bytesToBase64Url(new Uint8Array(bits));
}

export async function verifyClientAuthProof(
  clientAuthProof: string,
  serverSalt: string,
  expectedHash: string,
): Promise<boolean> {
  const actualHash = await hashClientAuthProof(clientAuthProof, serverSalt);
  return constantTimeEqualStrings(actualHash, expectedHash);
}

function decodeServerEncKey(rawKey: string): Uint8Array {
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
  keys.set(activeId, decodeServerEncKey(primaryKey));

  if (previousKeysCsv?.trim()) {
    for (const entry of previousKeysCsv.split(',')) {
      const trimmed = entry.trim();
      if (!trimmed) continue;
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx <= 0) {
        throw new Error('SERVER_ENC_KEY_PREVIOUS entries must be <keyId>:<base64Key>');
      }
      const kid = trimmed.slice(0, colonIdx).trim();
      const raw = trimmed.slice(colonIdx + 1).trim();
      if (!/^[a-zA-Z0-9_-]{1,16}$/.test(kid) || keys.has(kid)) {
        throw new Error(`Invalid or duplicate keyId in SERVER_ENC_KEY_PREVIOUS: ${kid}`);
      }
      keys.set(kid, decodeServerEncKey(raw));
    }
  }
  return { activeId, keys };
}

function resolveKeyring(input: ServerEncKeyInput): ServerKeyring {
  return typeof input === 'string' ? parseServerKeyring(input) : input;
}

function derivePurposeKey(
  masterKey: Uint8Array,
  purpose: WorkerEncryptionPurpose,
): Uint8Array {
  return hkdf(sha256, masterKey, HKDF_SALT, utf8ToBytes(`purpose:${purpose}`), 32);
}

export function isEncryptedEnvelope(value: string): boolean {
  return value.startsWith('v2.gcm.') || value.startsWith('v1.gcm.');
}

export function assertValidWorkerSecrets(env: WorkerEnv): ServerKeyring {
  if (!env.JWT_SECRET || isWeakSecret(env.JWT_SECRET)) {
    throw new WorkerSecretConfigError(
      'JWT_SECRET must be configured with at least 32 bytes of non-placeholder entropy',
    );
  }
  if (!env.SETUP_TOKEN || env.SETUP_TOKEN.trim().length < 16 || /^replace-with/i.test(env.SETUP_TOKEN.trim())) {
    throw new WorkerSecretConfigError('SETUP_TOKEN must be configured with a strong secret');
  }
  let keyring: ServerKeyring;
  try {
    keyring = parseServerKeyring(
      env.SERVER_ENC_KEY,
      env.SERVER_ENC_KEY_ID,
      env.SERVER_ENC_KEY_PREVIOUS,
    );
  } catch (err) {
    throw new WorkerSecretConfigError(
      err instanceof Error ? err.message : 'Invalid SERVER_ENC_KEY',
    );
  }
  const activeBytes = keyring.keys.get(keyring.activeId)!;
  if (new Set(activeBytes).size < 8) {
    throw new WorkerSecretConfigError('SERVER_ENC_KEY lacks sufficient entropy');
  }
  return keyring;
}

export async function encryptServerSecret(
  keyInput: ServerEncKeyInput,
  plaintext: string,
  aad: string,
  purpose: WorkerEncryptionPurpose = 'totp',
): Promise<string> {
  const keyring = resolveKeyring(keyInput);
  const masterKey = keyring.keys.get(keyring.activeId);
  if (!masterKey) {
    throw new Error(`Missing active encryption key '${keyring.activeId}'`);
  }
  const derivedKey = derivePurposeKey(masterKey, purpose);
  try {
    const v1 = await encryptAesGcm(derivedKey, utf8ToBytes(plaintext), aad);
    return `v2.gcm.${keyring.activeId}.${v1.slice('v1.gcm.'.length)}`;
  } finally {
    derivedKey.fill(0);
  }
}

export async function decryptServerSecret(
  keyInput: ServerEncKeyInput,
  ciphertext: string,
  aad: string,
  purpose: WorkerEncryptionPurpose = 'totp',
): Promise<string> {
  if (typeof ciphertext !== 'string' || !ciphertext) {
    throw new Error('Ciphertext must be a non-empty string');
  }
  const keyring = resolveKeyring(keyInput);

  if (ciphertext.startsWith('v2.gcm.')) {
    const parts = ciphertext.split('.');
    if (parts.length !== 5 || parts[0] !== 'v2' || parts[1] !== 'gcm') {
      throw new Error('Malformed v2 ciphertext envelope');
    }
    const kid = parts[2]!;
    const ivB64 = parts[3]!;
    const ctB64 = parts[4]!;
    const masterKey = keyring.keys.get(kid);
    if (!masterKey) {
      throw new Error(`Unknown encryption key version: ${kid}`);
    }
    const derivedKey = derivePurposeKey(masterKey, purpose);
    try {
      const decrypted = await decryptAesGcm(derivedKey, `v1.gcm.${ivB64}.${ctB64}`, aad);
      return new TextDecoder('utf-8', { fatal: true }).decode(decrypted);
    } finally {
      derivedKey.fill(0);
    }
  }

  if (ciphertext.startsWith('v1.gcm.')) {
    let lastErr: unknown;
    for (const masterKey of keyring.keys.values()) {
      try {
        const decrypted = await decryptAesGcm(masterKey, ciphertext, aad);
        return new TextDecoder('utf-8', { fatal: true }).decode(decrypted);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('Decryption failed');
  }

  throw new Error('Unsupported or plaintext ciphertext envelope');
}
