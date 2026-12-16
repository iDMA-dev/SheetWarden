import { hmac } from '@noble/hashes/hmac';
import { sha1 } from '@noble/hashes/sha1';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import type { TotpAlgorithm } from '@hugo-pass/shared-types';
import {
  base32ToBytes,
  bytesToBase32,
  bytesToBase64Url,
  constantTimeEqualStrings,
  randomBytes,
  randomInt,
  utf8ToBytes,
} from './encoding.js';

export interface TotpOptions {
  timestampMs?: number;
  period?: number;
  digits?: 6 | 8;
  algorithm?: TotpAlgorithm;
}

export interface TotpCodeResult {
  code: string;
  remainingSeconds: number;
  period: number;
  counter: number;
}

export interface VerifyTotpOptions extends TotpOptions {
  window?: number;
}

export interface VerifyTotpResult {
  valid: boolean;
  matchedCounter?: number;
}

export interface ParsedOtpAuthUri {
  type: 'totp';
  label: string;
  issuer?: string;
  accountName?: string;
  secret: string;
  algorithm: TotpAlgorithm;
  digits: 6 | 8;
  period: number;
}

const RECOVERY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

function computeHmac(algorithm: TotpAlgorithm, key: Uint8Array, msg: Uint8Array): Uint8Array {
  switch (algorithm) {
    case 'SHA1':
      return hmac(sha1, key, msg);
    case 'SHA256':
      return hmac(sha256, key, msg);
    case 'SHA512':
      return hmac(sha512, key, msg);
  }
}

export function generateTotpSecret(byteLength = 20): string {
  return bytesToBase32(randomBytes(byteLength));
}

export function buildOtpAuthUri(params: {
  issuer: string;
  accountName: string;
  secret: string;
  algorithm?: TotpAlgorithm;
  digits?: 6 | 8;
  period?: number;
}): string {
  const algorithm = params.algorithm ?? 'SHA1';
  const digits = params.digits ?? 6;
  const period = params.period ?? 30;
  const label = `${encodeURIComponent(params.issuer)}:${encodeURIComponent(params.accountName)}`;
  const query = new URLSearchParams({
    secret: params.secret.toUpperCase().replace(/[\s=-]+/g, ''),
    issuer: params.issuer,
    algorithm,
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}

export function parseOtpAuthUri(uri: string): ParsedOtpAuthUri {
  let parsed: URL;
  try {
    parsed = new URL(uri.trim());
  } catch {
    throw new Error('Invalid otpauth URI');
  }
  if (parsed.protocol !== 'otpauth:' || parsed.host.toLowerCase() !== 'totp') {
    throw new Error('Only otpauth://totp URIs are supported');
  }
  const secret = parsed.searchParams.get('secret');
  if (!secret) {
    throw new Error('otpauth URI is missing secret');
  }
  // Validate Base32 secret
  base32ToBytes(secret);

  const rawAlg = (parsed.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
  const algorithm: TotpAlgorithm =
    rawAlg === 'SHA256' || rawAlg === 'SHA512' ? rawAlg : 'SHA1';

  const rawDigits = Number(parsed.searchParams.get('digits') ?? '6');
  const digits: 6 | 8 = rawDigits === 8 ? 8 : 6;

  const rawPeriod = Number(parsed.searchParams.get('period') ?? '30');
  const period =
    Number.isInteger(rawPeriod) && rawPeriod >= 15 && rawPeriod <= 120 ? rawPeriod : 30;

  const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, ''));
  const colonIdx = label.indexOf(':');
  const labelIssuer = colonIdx > 0 ? label.slice(0, colonIdx) : undefined;
  const accountName = colonIdx > 0 ? label.slice(colonIdx + 1) : label || undefined;
  const issuer = parsed.searchParams.get('issuer') ?? labelIssuer;

  return {
    type: 'totp',
    label,
    issuer,
    accountName,
    secret: secret.toUpperCase().replace(/[\s=-]+/g, ''),
    algorithm,
    digits,
    period,
  };
}

export function generateHotpForCounter(
  secretBytes: Uint8Array,
  counter: number,
  digits: 6 | 8 = 6,
  algorithm: TotpAlgorithm = 'SHA1',
): string {
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const digest = computeHmac(algorithm, secretBytes, counterBytes);
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);

  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, '0');
}

export function generateTotpCode(secret: string, options: TotpOptions = {}): TotpCodeResult {
  const period = options.period ?? 30;
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'SHA1';
  const timestampSec = Math.floor((options.timestampMs ?? Date.now()) / 1000);
  const counter = Math.floor(timestampSec / period);
  const remainingSeconds = period - (timestampSec % period);
  const secretBytes = base32ToBytes(secret);
  const code = generateHotpForCounter(secretBytes, counter, digits, algorithm);

  return {
    code,
    remainingSeconds,
    period,
    counter,
  };
}

export function verifyTotpCode(
  secret: string,
  candidateCode: string,
  options: VerifyTotpOptions = {},
): VerifyTotpResult {
  const cleaned = candidateCode.replace(/\s+/g, '');
  const digits = options.digits ?? 6;
  if (!new RegExp(`^\\d{${digits}}$`).test(cleaned)) {
    return { valid: false };
  }

  const period = options.period ?? 30;
  const algorithm = options.algorithm ?? 'SHA1';
  const window = options.window ?? 1;
  const timestampSec = Math.floor((options.timestampMs ?? Date.now()) / 1000);
  const currentCounter = Math.floor(timestampSec / period);
  const secretBytes = base32ToBytes(secret);

  let matchedCounter: number | undefined;
  for (let delta = -window; delta <= window; delta++) {
    const counter = currentCounter + delta;
    if (counter < 0) continue;
    const expected = generateHotpForCounter(secretBytes, counter, digits, algorithm);
    if (constantTimeEqualStrings(cleaned, expected) && matchedCounter === undefined) {
      matchedCounter = counter;
    }
  }

  return matchedCounter !== undefined
    ? { valid: true, matchedCounter }
    : { valid: false };
}

export function generateRecoveryCodes(count = 10): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const parts: string[] = [];
    for (let g = 0; g < 3; g++) {
      let group = '';
      for (let c = 0; c < 4; c++) {
        group += RECOVERY_ALPHABET[randomInt(RECOVERY_ALPHABET.length)]!;
      }
      parts.push(group);
    }
    codes.push(parts.join('-'));
  }
  return codes;
}

export function normalizeRecoveryCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function hashRecoveryCode(code: string, salt: string): string {
  const normalized = normalizeRecoveryCode(code);
  return bytesToBase64Url(
    sha256(utf8ToBytes(`hugo-pass:recovery:v1:${salt}:${normalized}`)),
  );
}
