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

const JWT_HKDF_SALT = utf8ToBytes('hugo-bw:jwt-hkdf:v1');

export type BwJwtDomain = 'access' | 'register_verify';

export interface BwAccessJwtClaims {
  nbf: number;
  iat: number;
  exp: number;
  iss: string;
  aud: string;
  sub: string;
  token_use: 'access';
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
  jti: string;
  iss: string;
  email: string;
  name?: string | null;
  exp: number;
  iat: number;
  nbf: number;
}

const JwtHeaderSchema = z
  .object({
    alg: z.literal('HS256'),
    typ: z.literal('JWT'),
  })
  .strict();

const AccessClaimsSchema = z.object({
  nbf: z.number().int(),
  iat: z.number().int(),
  exp: z.number().int(),
  iss: z.string().min(1).max(512),
  aud: z.string().min(1).max(256),
  sub: z.string().min(1).max(128),
  token_use: z.literal('access'),
  premium: z.boolean(),
  name: z.string().max(256).nullable(),
  email: z.string().email().max(254),
  email_verified: z.literal(true),
  sstamp: z.string().min(1).max(128),
  device: z.string().min(1).max(256),
  scope: z.array(z.string().max(64)).max(10),
  amr: z.array(z.string().max(64)).max(10),
});

const RegisterVerifyClaimsSchema = z.object({
  typ: z.literal('register_verify'),
  jti: z.string().min(8).max(128),
  iss: z.string().min(1).max(512),
  email: z.string().email().max(254),
  name: z.string().max(256).nullable().optional(),
  exp: z.number().int(),
  iat: z.number().int(),
  nbf: z.number().int(),
});

async function importDomainHmacKey(
  secret: string,
  domain: BwJwtDomain,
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
    utf8ToBytes(`hugo-bw:jwt:${domain}:v1`),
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

async function signRawJwt<T extends object>(
  payloadObj: T,
  secret: string,
  domain: BwJwtDomain,
): Promise<string> {
  const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const payload = bytesToBase64Url(utf8ToBytes(JSON.stringify(payloadObj)));
  const signingInput = `${header}.${payload}`;
  const key = await importDomainHmacKey(secret, domain, 'sign');
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    toBufferSource(utf8ToBytes(signingInput)),
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

async function verifyRawJwt(
  token: string,
  secret: string,
  domain: BwJwtDomain,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<unknown | null> {
  if (typeof token !== 'string' || token.length > 8192) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  try {
    const headerRaw = JSON.parse(bytesToUtf8(base64UrlToBytes(headerB64))) as unknown;
    const headerCheck = JwtHeaderSchema.safeParse(headerRaw);
    if (!headerCheck.success) return null;

    const key = await importDomainHmacKey(secret, domain, 'verify');
    const signingInput = `${headerB64}.${payloadB64}`;
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      toBufferSource(base64UrlToBytes(sigB64)),
      toBufferSource(utf8ToBytes(signingInput)),
    );
    if (!valid) return null;

    const rawClaims = JSON.parse(bytesToUtf8(base64UrlToBytes(payloadB64))) as {
      exp?: unknown;
      nbf?: unknown;
      iat?: unknown;
    };
    if (typeof rawClaims.exp !== 'number' || rawClaims.exp <= nowSec) return null;
    if (typeof rawClaims.nbf !== 'number' || rawClaims.nbf > nowSec + 60) return null;
    if (typeof rawClaims.iat !== 'number' || rawClaims.iat > nowSec + 60) return null;
    if (rawClaims.exp < rawClaims.iat) return null;
    return rawClaims;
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
    iat: nowSec,
    exp: nowSec + ttlSeconds,
    iss: input.issuer,
    aud: 'sheetwarden-api',
    sub: input.userId,
    token_use: 'access',
    premium: true,
    name: input.name,
    email: input.email.trim().toLowerCase(),
    email_verified: true,
    sstamp: input.securityStamp,
    device: input.deviceIdentifier,
    scope: ['api', 'offline_access'],
    amr: ['Application'],
  };
  return signRawJwt(claims, secret, 'access');
}

export async function verifyAccessJwt(
  token: string,
  secret: string,
  expectedIssuers: string[] | string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<BwAccessJwtClaims | null> {
  const raw = await verifyRawJwt(token, secret, 'access', nowSec);
  if (!raw) return null;
  const parsed = AccessClaimsSchema.safeParse(raw);
  if (!parsed.success) return null;

  const allowedIssuers = Array.isArray(expectedIssuers)
    ? expectedIssuers
    : [expectedIssuers];
  if (!allowedIssuers.includes(parsed.data.iss)) return null;
  if (parsed.data.aud !== 'sheetwarden-api') return null;

  return parsed.data;
}

export async function signRegisterVerifyJwt(
  email: string,
  secret: string,
  issuer: string,
  ttlSeconds = 900,
  nowSec = Math.floor(Date.now() / 1000),
  name?: string | null,
): Promise<string> {
  const claims: RegisterVerifyClaims = {
    typ: 'register_verify',
    jti: crypto.randomUUID(),
    iss: issuer,
    email: email.trim().toLowerCase(),
    name: name ?? null,
    iat: nowSec,
    nbf: nowSec,
    exp: nowSec + ttlSeconds,
  };
  return signRawJwt(claims, secret, 'register_verify');
}

export async function verifyRegisterVerifyJwt(
  token: string,
  secret: string,
  expectedIssuers: string[] | string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<RegisterVerifyClaims | null> {
  const raw = await verifyRawJwt(token, secret, 'register_verify', nowSec);
  if (!raw) return null;
  const parsed = RegisterVerifyClaimsSchema.safeParse(raw);
  if (!parsed.success) return null;

  const allowedIssuers = Array.isArray(expectedIssuers)
    ? expectedIssuers
    : [expectedIssuers];
  if (!allowedIssuers.includes(parsed.data.iss)) return null;

  return parsed.data;
}
