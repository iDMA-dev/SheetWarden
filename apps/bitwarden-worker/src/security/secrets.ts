import type { Context } from 'hono';
import type { BitwardenWorkerEnv } from '../types.js';
import { parseServerKeyring, type ServerKeyring } from './crypto.js';

export class SecretConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecretConfigError';
  }
}

const WEAK_SECRET_PATTERNS = [
  /^replace-with/i,
  /^changeme/i,
  /^placeholder/i,
  /^example/i,
  /^default[-_]?secret/i,
  /^test[-_]?secret$/i,
  /^secret$/i,
];

function isWeakSecret(value: string): boolean {
  const trimmed = value.trim();
  const bytes = new TextEncoder().encode(trimmed);
  if (bytes.byteLength < 32) return true;
  if (new Set(trimmed).size < 10) return true;
  return WEAK_SECRET_PATTERNS.some((re) => re.test(trimmed));
}

function isLocalhostHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
}

export function validatePublicUrl(
  rawUrl: string,
  fieldName: string,
  allowInsecureHttp: boolean,
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SecretConfigError(`${fieldName} is not a valid URL`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new SecretConfigError(`${fieldName} must be a clean origin URL without credentials, query, or hash`);
  }
  const isHttps = parsed.protocol === 'https:';
  const isAllowedLocalHttp =
    allowInsecureHttp && parsed.protocol === 'http:' && isLocalhostHost(parsed.hostname);
  if (!isHttps && !isAllowedLocalHttp) {
    throw new SecretConfigError(`${fieldName} must use https://`);
  }
  return parsed.origin;
}

/**
 * Validates all security-critical worker environment configuration and secrets (fail closed).
 */
export function assertValidWorkerSecrets(env: BitwardenWorkerEnv): {
  keyring: ServerKeyring;
  publicBaseUrl?: string;
  backupBaseUrl?: string;
} {
  if (!env.JWT_SECRET || isWeakSecret(env.JWT_SECRET)) {
    throw new SecretConfigError(
      'JWT_SECRET must be configured with at least 32 bytes of non-placeholder entropy',
    );
  }

  let keyring: ServerKeyring;
  try {
    keyring = parseServerKeyring(
      env.SERVER_ENC_KEY,
      env.SERVER_ENC_KEY_ID,
      env.SERVER_ENC_KEY_PREVIOUS,
    );
  } catch (err) {
    throw new SecretConfigError(
      err instanceof Error ? err.message : 'Invalid SERVER_ENC_KEY configuration',
    );
  }

  const activeBytes = keyring.keys.get(keyring.activeId)!;
  if (new Set(activeBytes).size < 8) {
    throw new SecretConfigError('SERVER_ENC_KEY lacks sufficient entropy');
  }

  if (env.ENCRYPT_SHEET_AT_REST === 'false' && env.ALLOW_UNENCRYPTED_SHEET_IN_DEV !== 'true') {
    throw new SecretConfigError(
      'ENCRYPT_SHEET_AT_REST=false is prohibited unless ALLOW_UNENCRYPTED_SHEET_IN_DEV=true',
    );
  }

  const allowInsecureHttp = env.ALLOW_INSECURE_HTTP === 'true';
  const publicBaseUrl = env.PUBLIC_BASE_URL?.trim()
    ? validatePublicUrl(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL', allowInsecureHttp)
    : undefined;
  const backupBaseUrl = env.BACKUP_SERVER_URL?.trim()
    ? validatePublicUrl(env.BACKUP_SERVER_URL, 'BACKUP_SERVER_URL', allowInsecureHttp)
    : undefined;

  return { keyring, publicBaseUrl, backupBaseUrl };
}

/**
 * Resolves the trusted server origin for OAuth redirect URIs, JWT issuers, and Bitwarden /api/config.
 * Never trusts arbitrary Host headers when PUBLIC_BASE_URL is configured.
 */
export function resolveTrustedBaseUrl(c: Context, env: BitwardenWorkerEnv): string {
  const allowInsecureHttp = env.ALLOW_INSECURE_HTTP === 'true';
  const reqUrl = new URL(c.req.url);
  const reqOrigin = reqUrl.origin;

  const configuredPrimary = env.PUBLIC_BASE_URL?.trim()
    ? validatePublicUrl(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL', allowInsecureHttp)
    : undefined;
  const configuredBackup = env.BACKUP_SERVER_URL?.trim()
    ? validatePublicUrl(env.BACKUP_SERVER_URL, 'BACKUP_SERVER_URL', allowInsecureHttp)
    : undefined;

  if (configuredPrimary) {
    if (configuredBackup && reqOrigin === configuredBackup) {
      return configuredBackup;
    }
    return configuredPrimary;
  }

  if (
    reqUrl.protocol === 'https:' ||
    (allowInsecureHttp && reqUrl.protocol === 'http:' && isLocalhostHost(reqUrl.hostname))
  ) {
    return reqOrigin;
  }

  throw new SecretConfigError('Untrusted non-HTTPS request origin without PUBLIC_BASE_URL');
}

export function getTrustedServerOrigins(c: Context, env: BitwardenWorkerEnv): Set<string> {
  const allowInsecureHttp = env.ALLOW_INSECURE_HTTP === 'true';
  const origins = new Set<string>();
  if (env.PUBLIC_BASE_URL?.trim()) {
    origins.add(validatePublicUrl(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL', allowInsecureHttp));
  }
  if (env.BACKUP_SERVER_URL?.trim()) {
    origins.add(validatePublicUrl(env.BACKUP_SERVER_URL, 'BACKUP_SERVER_URL', allowInsecureHttp));
  }
  if (!env.PUBLIC_BASE_URL?.trim()) {
    const reqUrl = new URL(c.req.url);
    if (
      reqUrl.protocol === 'https:' ||
      (allowInsecureHttp && reqUrl.protocol === 'http:' && isLocalhostHost(reqUrl.hostname))
    ) {
      origins.add(reqUrl.origin);
    }
  }
  return origins;
}
