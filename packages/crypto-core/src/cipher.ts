import {
  base64UrlToBytes,
  bytesToBase64Url,
  randomBytes,
  toBufferSource,
  utf8ToBytes,
} from './encoding.js';

const CIPHER_PREFIX = 'v1.gcm';
const IV_LENGTH_BYTES = 12;
const KEY_LENGTH_BYTES = 32;

async function importAesGcmKey(
  keyBytes: Uint8Array,
  usage: KeyUsage,
): Promise<CryptoKey> {
  if (keyBytes.byteLength !== KEY_LENGTH_BYTES) {
    throw new Error(`AES-256-GCM requires a 32-byte key (got ${keyBytes.byteLength})`);
  }
  return crypto.subtle.importKey(
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export async function encryptAesGcmWithKey(
  cryptoKey: CryptoKey,
  plaintext: Uint8Array,
  aad: string,
): Promise<string> {
  if (!aad) {
    throw new Error('AAD is required for AES-256-GCM encryption');
  }
  const iv = randomBytes(IV_LENGTH_BYTES);
  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(iv),
      additionalData: toBufferSource(utf8ToBytes(aad)),
      tagLength: 128,
    },
    cryptoKey,
    toBufferSource(plaintext),
  );

  const cipherBytes = new Uint8Array(encrypted);
  return `${CIPHER_PREFIX}.${bytesToBase64Url(iv)}.${bytesToBase64Url(cipherBytes)}`;
}

/**
 * Encrypts plaintext using AES-256-GCM with a fresh 96-bit CSPRNG nonce and mandatory AAD.
 * Output format: `v1.gcm.<base64url(iv)>.<base64url(ciphertext_and_tag)>`.
 */
export async function encryptAesGcm(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aad: string,
): Promise<string> {
  if (!aad) {
    throw new Error('AAD is required for AES-256-GCM encryption');
  }
  const cryptoKey = await importAesGcmKey(keyBytes, 'encrypt');
  return encryptAesGcmWithKey(cryptoKey, plaintext, aad);
}

export async function decryptAesGcmWithKey(
  cryptoKey: CryptoKey,
  encoded: string,
  aad: string,
): Promise<Uint8Array> {
  if (!aad) {
    throw new Error('AAD is required for AES-256-GCM decryption');
  }
  const parts = encoded.split('.');
  if (parts.length !== 4 || `${parts[0]}.${parts[1]}` !== CIPHER_PREFIX) {
    throw new Error('Unsupported or malformed ciphertext envelope');
  }

  const iv = base64UrlToBytes(parts[2]!);
  if (iv.byteLength !== IV_LENGTH_BYTES) {
    throw new Error(`Invalid AES-GCM IV length: ${iv.byteLength}`);
  }
  const cipherBytes = base64UrlToBytes(parts[3]!);
  if (cipherBytes.byteLength < 16) {
    throw new Error('Malformed AES-GCM ciphertext: missing authentication tag');
  }

  try {
    const plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toBufferSource(iv),
        additionalData: toBufferSource(utf8ToBytes(aad)),
        tagLength: 128,
      },
      cryptoKey,
      toBufferSource(cipherBytes),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new Error('Decryption failed: invalid key, corrupted ciphertext, or AAD mismatch');
  }
}

/**
 * Decrypts `v1.gcm.<iv>.<ciphertext_and_tag>` and verifies AAD + GCM tag.
 */
export async function decryptAesGcm(
  keyBytes: Uint8Array,
  encoded: string,
  aad: string,
): Promise<Uint8Array> {
  if (!aad) {
    throw new Error('AAD is required for AES-256-GCM decryption');
  }
  const cryptoKey = await importAesGcmKey(keyBytes, 'decrypt');
  return decryptAesGcmWithKey(cryptoKey, encoded, aad);
}
