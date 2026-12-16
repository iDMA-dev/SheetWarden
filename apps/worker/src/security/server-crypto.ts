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

// Cloudflare Workers Web Crypto PBKDF2 supports up to 100,000 iterations.
const SERVER_PBKDF2_ITERATIONS = 100_000;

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
  // Support either base64 or base64url 32-byte key
  const bytes =
    trimmed.includes('-') || trimmed.includes('_')
      ? base64UrlToBytes(trimmed)
      : base64ToBytes(trimmed);

  if (bytes.byteLength !== 32) {
    throw new Error(`SERVER_ENC_KEY must decode to 32 bytes (got ${bytes.byteLength})`);
  }
  return bytes;
}

export async function encryptServerSecret(
  serverEncKey: string,
  plaintext: string,
  aad: string,
): Promise<string> {
  const keyBytes = decodeServerEncKey(serverEncKey);
  return encryptAesGcm(keyBytes, utf8ToBytes(plaintext), aad);
}

export async function decryptServerSecret(
  serverEncKey: string,
  ciphertext: string,
  aad: string,
): Promise<string> {
  const keyBytes = decodeServerEncKey(serverEncKey);
  const decrypted = await decryptAesGcm(keyBytes, ciphertext, aad);
  return new TextDecoder().decode(decrypted);
}
