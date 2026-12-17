import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';

export interface BwAccessJwtClaims {
  nbf: number;
  exp: number;
  iss: string;
  sub: string;
  premium: boolean;
  name: string | null;
  email: string;
  email_verified: boolean;
  sstamp: string;
  device: string;
  scope: string[];
  amr: string[];
}

export interface RegisterVerifyClaims {
  typ: 'register_verify';
  email: string;
  name?: string | null;
  exp: number;
  iat: number;
}

async function importHmacKey(secret: string, usage: KeyUsage): Promise<CryptoKey> {
  if (!secret || secret.length < 16) {
    throw new Error('JWT_SECRET must be configured with at least 16 characters');
  }
  return crypto.subtle.importKey(
    'raw',
    toBufferSource(utf8ToBytes(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    [usage],
  );
}

async function signRawJwt<T extends object>(payloadObj: T, secret: string): Promise<string> {
  const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const payload = bytesToBase64Url(utf8ToBytes(JSON.stringify(payloadObj)));
  const signingInput = `${header}.${payload}`;
  const key = await importHmacKey(secret, 'sign');
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    toBufferSource(utf8ToBytes(signingInput)),
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

async function verifyRawJwt<T extends { exp?: number }>(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<T | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  try {
    const key = await importHmacKey(secret, 'verify');
    const signingInput = `${headerB64}.${payloadB64}`;
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      toBufferSource(base64UrlToBytes(sigB64)),
      toBufferSource(utf8ToBytes(signingInput)),
    );
    if (!valid) return null;

    const header = JSON.parse(bytesToUtf8(base64UrlToBytes(headerB64))) as {
      alg?: string;
    };
    if (header.alg !== 'HS256') return null;

    const claims = JSON.parse(bytesToUtf8(base64UrlToBytes(payloadB64))) as T;
    if (typeof claims.exp !== 'number' || claims.exp <= nowSec) return null;
    return claims;
  } catch {
    return null;
  }
}

export async function signAccessJwt(
  input: {
    issuer: string;
    userId: string;
    email: string;
    name: string | null;
    securityStamp: string;
    deviceIdentifier: string;
  },
  secret: string,
  ttlSeconds = 3600,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<string> {
  const claims: BwAccessJwtClaims = {
    nbf: nowSec,
    exp: nowSec + ttlSeconds,
    iss: input.issuer,
    sub: input.userId,
    premium: true,
    name: input.name,
    email: input.email,
    email_verified: true,
    sstamp: input.securityStamp,
    device: input.deviceIdentifier,
    scope: ['api', 'offline_access'],
    amr: ['Application'],
  };
  return signRawJwt(claims, secret);
}

export async function verifyAccessJwt(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<BwAccessJwtClaims | null> {
  const claims = await verifyRawJwt<BwAccessJwtClaims>(token, secret, nowSec);
  if (!claims || !claims.sub || !claims.sstamp || !claims.device) return null;
  if (typeof claims.nbf === 'number' && claims.nbf > nowSec + 60) return null;
  return claims;
}

export async function signRegisterVerifyJwt(
  email: string,
  secret: string,
  ttlSeconds = 1800,
  nowSec = Math.floor(Date.now() / 1000),
  name?: string | null,
): Promise<string> {
  const claims: RegisterVerifyClaims = {
    typ: 'register_verify',
    email: email.trim().toLowerCase(),
    name: name ?? null,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  return signRawJwt(claims, secret);
}

export async function verifyRegisterVerifyJwt(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<RegisterVerifyClaims | null> {
  const claims = await verifyRawJwt<RegisterVerifyClaims>(token, secret, nowSec);
  if (!claims || claims.typ !== 'register_verify' || !claims.email) return null;
  return claims;
}
