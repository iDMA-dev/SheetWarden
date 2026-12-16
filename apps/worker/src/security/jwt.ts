import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';

export type JwtTokenType = 'access' | 'mfa';

export interface JwtClaims {
  sub: string;
  typ: JwtTokenType;
  deviceId?: string;
  jti: string;
  iat: number;
  exp: number;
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

export async function signJwt(
  claims: Omit<JwtClaims, 'iat' | 'exp'>,
  secret: string,
  ttlSeconds: number,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ token: string; exp: number }> {
  const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const exp = nowSec + ttlSeconds;
  const fullClaims: JwtClaims = {
    ...claims,
    iat: nowSec,
    exp,
  };
  const payload = bytesToBase64Url(utf8ToBytes(JSON.stringify(fullClaims)));
  const signingInput = `${header}.${payload}`;
  const key = await importHmacKey(secret, 'sign');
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

    const claims = JSON.parse(bytesToUtf8(base64UrlToBytes(payloadB64))) as JwtClaims;
    if (claims.typ !== expectedType) return null;
    if (typeof claims.exp !== 'number' || claims.exp <= nowSec) return null;
    if (typeof claims.sub !== 'string' || !claims.sub) return null;
    return claims;
  } catch {
    return null;
  }
}
