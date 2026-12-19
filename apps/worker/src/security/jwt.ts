import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { z } from 'zod';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';

const JWT_HKDF_SALT = utf8ToBytes('hugo-pass:jwt-hkdf:v1');

export type JwtTokenType = 'access' | 'mfa';

export interface JwtClaims {
  sub: string;
  typ: JwtTokenType;
  deviceId?: string;
  authGeneration?: number;
  jti: string;
  iat: number;
  nbf: number;
  exp: number;
}

const JwtHeaderSchema = z
  .object({
    alg: z.literal('HS256'),
    typ: z.literal('JWT'),
  })
  .strict();

const JwtClaimsSchema = z.object({
  sub: z.string().min(1).max(128),
  typ: z.enum(['access', 'mfa']),
  deviceId: z.string().min(1).max(128).optional(),
  authGeneration: z.number().int().min(1).optional(),
  jti: z.string().min(1).max(128),
  iat: z.number().int(),
  nbf: z.number().int(),
  exp: z.number().int(),
});

async function importDomainHmacKey(
  secret: string,
  domain: JwtTokenType,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const secretBytes = utf8ToBytes(secret);
  if (secretBytes.byteLength < 32) {
    throw new Error('JWT_SECRET must be configured with at least 32 bytes');
  }
  const derived = hkdf(
    sha256,
    secretBytes,
    JWT_HKDF_SALT,
    utf8ToBytes(`hugo-pass:jwt:${domain}:v1`),
    32,
  );
  try {
    return await crypto.subtle.importKey(
      'raw',
      toBufferSource(derived),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      [usage],
    );
  } finally {
    derived.fill(0);
  }
}

export async function signJwt(
  claims: Omit<JwtClaims, 'iat' | 'nbf' | 'exp'>,
  secret: string,
  ttlSeconds: number,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ token: string; exp: number }> {
  const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const exp = nowSec + ttlSeconds;
  const fullClaims: JwtClaims = {
    ...claims,
    iat: nowSec,
    nbf: nowSec,
    exp,
  };
  const payload = bytesToBase64Url(utf8ToBytes(JSON.stringify(fullClaims)));
  const signingInput = `${header}.${payload}`;
  const key = await importDomainHmacKey(secret, claims.typ, 'sign');
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    toBufferSource(utf8ToBytes(signingInput)),
  );
  return {
    token: `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`,
    exp,
  };
}

export async function verifyJwt(
  token: string,
  secret: string,
  expectedType: JwtTokenType,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<JwtClaims | null> {
  if (typeof token !== 'string' || token.length > 4096) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  try {
    const headerRaw = JSON.parse(bytesToUtf8(base64UrlToBytes(headerB64))) as unknown;
    if (!JwtHeaderSchema.safeParse(headerRaw).success) return null;

    const key = await importDomainHmacKey(secret, expectedType, 'verify');
    const signingInput = `${headerB64}.${payloadB64}`;
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      toBufferSource(base64UrlToBytes(sigB64)),
      toBufferSource(utf8ToBytes(signingInput)),
    );
    if (!valid) return null;

    const rawClaims = JSON.parse(bytesToUtf8(base64UrlToBytes(payloadB64))) as unknown;
    const parsed = JwtClaimsSchema.safeParse(rawClaims);
    if (!parsed.success) return null;
    const claims = parsed.data;
    if (claims.typ !== expectedType) return null;
    if (claims.exp <= nowSec) return null;
    if (claims.nbf > nowSec + 60) return null;
    if (claims.iat > nowSec + 60 || claims.exp < claims.iat) return null;
    return claims;
  } catch {
    return null;
  }
}
