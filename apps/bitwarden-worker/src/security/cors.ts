import type { Context } from 'hono';
import type { BitwardenWorkerEnv } from '../types.js';
import { getTrustedServerOrigins } from './secrets.js';

const EXTENSION_SCHEMES = new Set([
  'chrome-extension:',
  'moz-extension:',
  'safari-web-extension:',
  'ms-browser-extension:',
]);

export function parseStrictOrigin(raw: string): URL | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toLowerCase() === 'null') return null;
  try {
    const parsed = new URL(trimmed);
    if (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.origin === 'null'
    ) {
      return null;
    }
    if (parsed.pathname !== '/' && parsed.pathname !== '') return null;
    if (parsed.search || parsed.hash || parsed.username || parsed.password) return null;
    return parsed;
  } catch {
    return null;
  }
}

function isAllowedExtensionOrigin(parsed: URL): boolean {
  if (!EXTENSION_SCHEMES.has(parsed.protocol)) return false;
  return /^[a-zA-Z0-9-]{8,64}$/.test(parsed.hostname) && parsed.port === '';
}

function parseConfiguredAllowlist(csv: string | undefined): Array<{
  protocol: string;
  hostname: string;
  port: string;
}> {
  if (!csv?.trim()) return [];
  const entries: Array<{ protocol: string; hostname: string; port: string }> = [];
  for (const part of csv.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const parsed = parseStrictOrigin(trimmed);
    if (!parsed) continue;
    entries.push({
      protocol: parsed.protocol,
      hostname: parsed.hostname.toLowerCase(),
      port: parsed.port,
    });
  }
  return entries;
}

export function isPortalOriginAllowed(
  c: Context,
  env: BitwardenWorkerEnv,
  originHeader: string,
): boolean {
  const parsed = parseStrictOrigin(originHeader);
  if (!parsed) return false;
  const trusted = getTrustedServerOrigins(c, env);
  return trusted.has(parsed.origin);
}

export function isBitwardenApiOriginAllowed(
  c: Context,
  env: BitwardenWorkerEnv,
  originHeader: string,
): boolean {
  const parsed = parseStrictOrigin(originHeader);
  if (!parsed) return false;

  const trusted = getTrustedServerOrigins(c, env);
  if (trusted.has(parsed.origin)) return true;
  if (isAllowedExtensionOrigin(parsed)) return true;

  const allowLocalhostDev = env.ALLOW_INSECURE_HTTP === 'true';
  if (
    allowLocalhostDev &&
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
  ) {
    return true;
  }

  for (const allowed of parseConfiguredAllowlist(env.ALLOWED_BW_ORIGINS)) {
    if (
      parsed.protocol === allowed.protocol &&
      parsed.hostname.toLowerCase() === allowed.hostname &&
      parsed.port === allowed.port
    ) {
      return true;
    }
  }
  return false;
}

export function isPortalPath(pathname: string): boolean {
  return pathname === '/' || pathname.startsWith('/portal/');
}
