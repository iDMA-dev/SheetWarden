import type { Context, Hono } from 'hono';
import { constantTimeEqualStrings } from '@hugo-pass/crypto-core';
import { redactSensitiveText, recordSecurityAudit } from '../security/audit.js';
import {
  InvalidJsonPayloadError,
  PayloadTooLargeError,
  readBoundedJson,
} from '../security/body-limit.js';
import { parseStrictOrigin } from '../security/cors.js';
import {
  decryptAtRest,
  encryptAtRest,
  generateRandomToken,
  isEncryptedEnvelope,
  sha256Base64Url,
  sha256Hex,
  verifyMasterPasswordServer,
  type ServerKeyring,
} from '../security/crypto.js';
import { consumeRateLimitBucket } from '../security/rate-limit.js';
import {
  assertValidWorkerSecrets,
  resolveTrustedBaseUrl,
  getTrustedServerOrigins,
} from '../security/secrets.js';
import {
  clearAllPortalAccessTokenCaches,
  revokeAllUserSessions,
} from '../security/sessions.js';
import { withVaultWriteLock, type VaultWriteLockOptions } from '../security/locks.js';
import {
  BODY_LIMITS,
  PortalCreateVaultSchema,
  PortalDisconnectSchema,
  PortalOAuthStartSchema,
  PortalSelectSheetSchema,
  PortalVerifyOwnerSchema,
} from '../security/validation.js';
import {
  DRIVE_SHEET_MIME,
  buildGoogleAuthUrl,
  createDriveFolder,
  createDriveSpreadsheet,
  exchangeGoogleAuthCode,
  getDriveFileMetadata,
  listDriveFolders,
  listDriveSpreadsheets,
  refreshGoogleAccessToken,
  revokeGoogleToken,
} from '../storage/google-drive.js';
import { GoogleSheetsBitwardenAdapter } from '../storage/google-sheets.js';
import { StorageIntegrityError } from '../storage/errors.js';
import type {
  BitwardenWorkerEnv,
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
  DisconnectedVaultRecord,
  KVStore,
  OAuthStateRecord,
  PortalSessionRecord,
  RegistrationCodeRecord,
  UserStorageBinding,
} from '../types.js';
import { PORTAL_CSS, PORTAL_JS } from './assets.js';
import { PORTAL_KDF_JS } from './kdf-bundle.js';
import { renderPortalHtml } from './ui.js';

const PORTAL_SESSION_TTL_SEC = 3600;
const OAUTH_STATE_TTL_SEC = 600;
const REG_CODE_TTL_SEC = 5 * 60;
const REG_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function getPortalCookieNames(isHttps: boolean): {
  sid: string;
  oauthBind: string;
} {
  return isHttps
    ? { sid: '__Host-hugo_portal_sid', oauthBind: '__Host-hugo_oauth_bind' }
    : { sid: 'hugo_portal_sid', oauthBind: 'hugo_oauth_bind' };
}

/**
 * Normalizes IPv4/IPv6 client addresses so devices sharing a home IPv6 /64 prefix match cleanly.
 */
export function normalizeClientNetworkId(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed || !trimmed.includes(':')) return trimmed;

  const zoneIdx = trimmed.indexOf('%');
  const clean = (zoneIdx === -1 ? trimmed : trimmed.slice(0, zoneIdx)).toLowerCase();

  const v4Mapped = clean.match(/^(?:::ffff:|(?:0+:){5}ffff:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (v4Mapped?.[1]) {
    return v4Mapped[1];
  }

  let groups: string[];
  if (clean.includes('::')) {
    const parts = clean.split('::');
    if (parts.length > 2) return trimmed;
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts[1] ? parts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return trimmed;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = clean.split(':');
  }

  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) {
    return trimmed;
  }

  const padded = groups.map((g) => g.padStart(4, '0'));
  return `${padded.slice(0, 4).join(':')}::/64`;
}

/**
 * Computes a short privacy-preserving hash of the client IP/network for same-network verification.
 */
export async function getClientIpHash(c: Context): Promise<string | null> {
  const allowDevXff =
    (c.env as BitwardenWorkerEnv | undefined)?.ALLOW_INSECURE_HTTP === 'true';
  const ip =
    c.req.header('CF-Connecting-IP')?.trim() ||
    (allowDevXff ? c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() : '') ||
    '';
  if (!ip) return null;
  return (await sha256Hex(normalizeClientNetworkId(ip))).slice(0, 16);
}

export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function isEmailAllowedForPortal(
  email: string,
  env: BitwardenWorkerEnv,
): boolean {
  const raw = (env.ALLOWED_EMAILS || env.ALLOWED_EMAIL || '').trim().toLowerCase();
  if (!raw) return true;
  const list = raw
    .split(',')
    .map((e) => e.trim())
    .filter(Boolean);
  if (list.length === 0) return true;
  return list.includes(email.trim().toLowerCase());
}

function buildCookieHeader(
  name: string,
  value: string,
  maxAge: number,
  isHttps: boolean,
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

function appendSetCookie(c: Context, cookieHeader: string): void {
  c.res.headers.append('Set-Cookie', cookieHeader);
}

function oauthRefreshAad(email: string): string {
  return `hugo-bw:oauth-rt:v1:${email}`;
}

function oauthClientSecretAad(email: string): string {
  return `hugo-bw:oauth-cs:v1:${email}`;
}

function oauthStateSecretAad(state: string): string {
  return `hugo-bw:oauth-state-cs:v1:${state}`;
}

function oauthStatePkceAad(state: string): string {
  return `hugo-bw:oauth-pkce:v1:${state}`;
}

export function normalizeRegistrationCode(raw: string): string {
  return raw.trim().toUpperCase().replace(/[\s-]+/g, '');
}

export function registrationCodeKey(email: string): string {
  return `bw:regcode:${email.trim().toLowerCase()}`;
}

function registrationCodeAad(email: string): string {
  return `hugo-bw:regcode:v1:${email.trim().toLowerCase()}`;
}

function generateRegistrationCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  const chars = Array.from(bytes, (b) => REG_CODE_ALPHABET[b % REG_CODE_ALPHABET.length]).join('');
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}

/**
 * Generates and stores an encrypted 5-minute single-use registration code + issuer IP hash for an email.
 */
export async function issueRegistrationCode(
  kv: KVStore,
  serverEncKey: string | ServerKeyring,
  email: string,
  ipHash?: string | null,
): Promise<{ code: string; expiresAt: number }> {
  const normalizedEmail = email.trim().toLowerCase();
  const code = generateRegistrationCode();
  const codeHash = await sha256Hex(normalizeRegistrationCode(code));
  const encryptedCode = await encryptAtRest(
    serverEncKey,
    code,
    registrationCodeAad(normalizedEmail),
    'regcode',
  );
  const now = Date.now();
  const expiresAt = now + REG_CODE_TTL_SEC * 1000;
  const record: RegistrationCodeRecord = {
    codeHash,
    encryptedCode,
    ipHash: ipHash ?? null,
    createdAt: now,
    expiresAt,
  };
  await kv.put(registrationCodeKey(normalizedEmail), JSON.stringify(record), {
    expirationTtl: REG_CODE_TTL_SEC,
  });
  return { code, expiresAt };
}

/**
 * Retrieves the currently active Portal registration code for an email, if unexpired.
 */
export async function getActiveRegistrationCode(
  kv: KVStore,
  serverEncKey: string | ServerKeyring,
  email: string,
): Promise<{
  rawRecord: string;
  code: string;
  codeHash: string;
  ipHash: string | null;
  expiresAt: number;
} | null> {
  const normalizedEmail = email.trim().toLowerCase();
  const raw = await kv.get(registrationCodeKey(normalizedEmail));
  if (!raw) return null;
  const rec = JSON.parse(raw) as RegistrationCodeRecord;
  if (Date.now() > rec.expiresAt) {
    await kv.delete(registrationCodeKey(normalizedEmail));
    return null;
  }
  const code = await decryptAtRest(
    serverEncKey,
    rec.encryptedCode,
    registrationCodeAad(normalizedEmail),
    'regcode',
  );
  return {
    rawRecord: raw,
    code,
    codeHash: rec.codeHash,
    ipHash: rec.ipHash ?? null,
    expiresAt: rec.expiresAt,
  };
}

export async function consumeRegistrationCodeAtomically(
  kv: KVStore,
  email: string,
  expectedRawRecord: string,
): Promise<boolean> {
  return kv.compareAndSwap(registrationCodeKey(email), expectedRawRecord, null);
}

/**
 * Deletes any active Portal registration code for an email after use or disconnect.
 */
export async function deleteRegistrationCode(
  kv: KVStore,
  email: string,
): Promise<void> {
  await kv.delete(registrationCodeKey(email));
}

export async function resolveUserOAuthCredentials(
  env: BitwardenWorkerEnv,
  record: {
    email: string;
    oauthClientId?: string;
    encryptedOAuthClientSecret?: string;
  },
  keyring?: ServerKeyring,
): Promise<{ clientId: string; clientSecret: string; mode: 'byo' | 'server' }> {
  if (record.oauthClientId && record.encryptedOAuthClientSecret) {
    const clientSecret = await decryptAtRest(
      keyring ?? env.SERVER_ENC_KEY,
      record.encryptedOAuthClientSecret,
      oauthClientSecretAad(record.email.trim().toLowerCase()),
      'oauth-cs',
    );
    return {
      clientId: record.oauthClientId,
      clientSecret,
      mode: 'byo',
    };
  }
  return {
    clientId: env.GOOGLE_OAUTH_CLIENT_ID ?? '',
    clientSecret: env.GOOGLE_OAUTH_CLIENT_SECRET ?? '',
    mode: 'server',
  };
}

export function portalSessionGenKey(email: string): string {
  return `bw:portal:gen:${email.trim().toLowerCase()}`;
}

export function disconnectedVaultKey(email: string): string {
  return `bw:disconnected:email:${email.trim().toLowerCase()}`;
}

export async function getPortalSessionGeneration(
  kv: KVStore,
  email: string,
): Promise<number> {
  const raw = await kv.get(portalSessionGenKey(email));
  const parsed = raw ? Number(raw) : 1;
  return Number.isInteger(parsed) && parsed >= 1 ? parsed : 1;
}

export async function getDisconnectedVault(
  kv: KVStore,
  email: string,
): Promise<DisconnectedVaultRecord | null> {
  const raw = await kv.get(disconnectedVaultKey(email));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as DisconnectedVaultRecord;
  } catch {
    return null;
  }
}

export async function getUserStorageBinding(
  kv: KVStore,
  email: string,
): Promise<UserStorageBinding | null> {
  const raw = await kv.get(`bw:binding:email:${email.trim().toLowerCase()}`);
  if (!raw) return null;
  return JSON.parse(raw) as UserStorageBinding;
}

export async function saveUserStorageBinding(
  kv: KVStore,
  binding: UserStorageBinding,
): Promise<void> {
  const normalized = binding.email.trim().toLowerCase();
  if (binding.userId) {
    const existingOwner = await kv.get(`bw:binding:uid:${binding.userId}`);
    if (existingOwner && existingOwner.trim().toLowerCase() !== normalized) {
      throw new Error('User ID is already bound to a different email account');
    }
  }
  if (binding.googleSub) {
    const existingSubOwner = await kv.get(`bw:binding:sub:${binding.googleSub}`);
    if (existingSubOwner && existingSubOwner.trim().toLowerCase() !== normalized) {
      throw new Error('Google account identity (sub) is already bound to a different email account');
    }
  }
  await kv.put(
    `bw:binding:email:${normalized}`,
    JSON.stringify({ ...binding, email: normalized }),
  );
  if (binding.userId) {
    await kv.put(`bw:binding:uid:${binding.userId}`, normalized);
  }
  if (binding.googleSub) {
    await kv.put(`bw:binding:sub:${binding.googleSub}`, normalized);
  }
}

function isPendingLegacyOwnerVerification(
  binding: UserStorageBinding | null,
): boolean {
  return Boolean(binding?.userId && !binding.googleSub);
}

function checkPortalBindingAccess(
  session: PortalSessionRecord,
  binding: UserStorageBinding | null,
): string | null {
  if (!binding) return null;
  if (isPendingLegacyOwnerVerification(binding)) {
    return 'Owner password verification is required before performing this action.';
  }
  if (!binding.googleSub) return null;
  if (!session.googleSub || !constantTimeEqualStrings(binding.googleSub, session.googleSub)) {
    return 'Google account identity (sub) mismatch for existing storage binding.';
  }
  return null;
}

function assertBindingOwnerSub(
  session: PortalSessionRecord,
  binding: UserStorageBinding | null,
): boolean {
  return checkPortalBindingAccess(session, binding) === null;
}

function stableCipherSnapshot(cipher: BwCipherRecord): string {
  const { userId: _uid, ...rest } = cipher;
  return JSON.stringify(rest);
}

function assertTargetVaultParity(
  currentFolders: BwFolderRecord[],
  targetFolders: BwFolderRecord[],
  currentCiphers: BwCipherRecord[],
  targetCiphers: BwCipherRecord[],
): boolean {
  const targetFolderMap = new Map(targetFolders.map((f) => [f.id, f]));
  for (const curFolder of currentFolders) {
    const tgtFolder = targetFolderMap.get(curFolder.id);
    if (!tgtFolder) return false;
    const curTs = Date.parse(curFolder.revisionDate);
    const tgtTs = Date.parse(tgtFolder.revisionDate);
    if (!Number.isFinite(curTs) || !Number.isFinite(tgtTs) || tgtTs < curTs) {
      return false;
    }
    if (tgtTs === curTs && tgtFolder.name !== curFolder.name) {
      return false;
    }
  }

  const targetCipherMap = new Map(targetCiphers.map((c) => [c.id, c]));
  for (const curCipher of currentCiphers) {
    const tgtCipher = targetCipherMap.get(curCipher.id);
    if (!tgtCipher) return false;
    const curTs = Date.parse(curCipher.revisionDate);
    const tgtTs = Date.parse(tgtCipher.revisionDate);
    if (!Number.isFinite(curTs) || !Number.isFinite(tgtTs) || tgtTs < curTs) {
      return false;
    }
    if (
      tgtTs === curTs &&
      stableCipherSnapshot(tgtCipher) !== stableCipherSnapshot(curCipher)
    ) {
      return false;
    }
  }

  return true;
}

async function canWriteSheetWithToken(
  accessToken: string,
  spreadsheetId: string,
  fetchFn: typeof fetch,
): Promise<boolean> {
  try {
    const meta = await getDriveFileMetadata(accessToken, spreadsheetId, fetchFn);
    if (
      meta.mimeType !== DRIVE_SHEET_MIME ||
      meta.trashed === true ||
      meta.capabilities?.canEdit === false
    ) {
      return false;
    }
    const rangeEnc = encodeURIComponent('BW_Users!A1:C1');
    const getUrl = `https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(
      spreadsheetId,
    )}/values/${rangeEnc}`;
    const getResp = await fetchFn(getUrl, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!getResp.ok) {
      return false;
    }
    let headerRow = ['id', 'updated_at', 'data_json'];
    try {
      const data = (await getResp.json()) as { values?: string[][] };
      if (data.values?.[0] && data.values[0].length > 0) {
        headerRow = data.values[0];
      }
    } catch {
      // Keep default header row if response body is empty
    }

    // Non-destructive idempotent write probe on the header row to verify write permission
    const putUrl = `${getUrl}?valueInputOption=RAW`;
    const putResp = await fetchFn(putUrl, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        range: 'BW_Users!A1:C1',
        majorDimension: 'ROWS',
        values: [headerRow],
      }),
    });
    return putResp.ok;
  } catch {
    return false;
  }
}

async function readActiveSheetUserWithFallback(params: {
  env: BitwardenWorkerEnv;
  kv: KVStore;
  keyring: ServerKeyring;
  session: PortalSessionRecord;
  binding: UserStorageBinding;
  encKey: ServerKeyring | undefined;
  fetchFn: typeof fetch;
}): Promise<{
  user: BwUserRecord | null;
  adapter: GoogleSheetsBitwardenAdapter;
  usedSessionFallback: boolean;
}> {
  const { env, kv, keyring, session, binding, encKey, fetchFn } = params;
  const allowPlaintextDev =
    !encKey && env.ALLOW_UNENCRYPTED_SHEET_IN_DEV === 'true';

  const makeSessionAdapter = async () => {
    const sessionRefresh = await decryptAtRest(
      keyring,
      session.encryptedRefreshToken,
      oauthRefreshAad(session.email),
      'oauth-rt',
    );
    const sessionOauth = await resolveUserOAuthCredentials(env, session, keyring);
    return new GoogleSheetsBitwardenAdapter({
      authMode: 'oauth-refresh',
      oauthClientId: sessionOauth.clientId,
      oauthClientSecret: sessionOauth.clientSecret,
      refreshToken: sessionRefresh,
      userEmail: session.email,
      spreadsheetId: binding.spreadsheetId,
      kv,
      serverEncKey: encKey,
      allowPlaintextDev,
      fetchImpl: fetchFn,
    });
  };

  if (binding.encryptedRefreshToken) {
    try {
      const oldRefresh = await decryptAtRest(
        keyring,
        binding.encryptedRefreshToken,
        oauthRefreshAad(session.email),
        'oauth-rt',
      );
      const oldOauth = await resolveUserOAuthCredentials(env, binding, keyring);
      const oldAdapter = new GoogleSheetsBitwardenAdapter({
        authMode: 'oauth-refresh',
        oauthClientId: oldOauth.clientId,
        oauthClientSecret: oldOauth.clientSecret,
        refreshToken: oldRefresh,
        userEmail: session.email,
        spreadsheetId: binding.spreadsheetId,
        kv,
        serverEncKey: encKey,
        allowPlaintextDev,
        fetchImpl: fetchFn,
      });
      const user = await oldAdapter.getUserByEmail(session.email);
      return { user, adapter: oldAdapter, usedSessionFallback: false };
    } catch (err) {
      if (err instanceof StorageIntegrityError) {
        throw err;
      }
      // Old OAuth grant may be revoked (invalid_grant / 401 / 403): fall back to active session credentials on the pinned binding.spreadsheetId.
    }
  }

  const sessionAdapter = await makeSessionAdapter();
  const user = await sessionAdapter.getUserByEmail(session.email);
  return { user, adapter: sessionAdapter, usedSessionFallback: true };
}

export async function resolveEmailByUserId(
  kv: KVStore,
  userId: string,
): Promise<string | null> {
  return kv.get(`bw:binding:uid:${userId}`);
}

interface GoogleErrorPayload {
  error?:
    | {
        code?: number;
        message?: string;
        status?: string;
        details?: Array<{
          reason?: string;
          metadata?: { service?: string };
        }>;
      }
    | string;
  error_description?: string;
}

function parseGoogleErrorPayload(raw: string): GoogleErrorPayload | null {
  const idx = raw.indexOf('{');
  if (idx === -1) return null;
  try {
    return JSON.parse(raw.slice(idx)) as GoogleErrorPayload;
  } catch {
    return null;
  }
}

export function formatPortalUpstreamError(err: unknown): {
  status: 400 | 401 | 403 | 413 | 502 | 500;
  message: string;
} {
  if (err instanceof PayloadTooLargeError) {
    return { status: 413, message: err.message };
  }
  if (err instanceof InvalidJsonPayloadError) {
    return { status: 400, message: err.message };
  }

  const raw = err instanceof Error ? err.message : String(err);
  const parsed = parseGoogleErrorPayload(raw);

  const errObj =
    parsed?.error && typeof parsed.error === 'object' ? parsed.error : undefined;
  const details = Array.isArray(errObj?.details) ? errObj.details : [];
  const hasServiceDisabled =
    details.some((d) => d?.reason === 'SERVICE_DISABLED') ||
    /SERVICE_DISABLED|has not been used in project|is disabled/i.test(raw);
  const serviceHint = details
    .map((d) => d?.metadata?.service ?? '')
    .filter(Boolean)
    .join(' ');

  if (
    hasServiceDisabled &&
    (/sheets\.googleapis\.com|Google Sheets API/i.test(raw) ||
      /sheets\.googleapis\.com/i.test(serviceHint))
  ) {
    return {
      status: 400,
      message:
        "Google Sheets API is not enabled in your Google Cloud project. Enable 'Google Sheets API' in Google Cloud Console (APIs & Services -> Library), wait ~1 minute, then retry (or switch to 'Pick Existing Sheet' if the sheet was already created).",
    };
  }

  if (
    hasServiceDisabled &&
    (/drive\.googleapis\.com|Google Drive API/i.test(raw) ||
      /drive\.googleapis\.com/i.test(serviceHint))
  ) {
    return {
      status: 400,
      message:
        "Google Drive API is not enabled in your Google Cloud project. Enable 'Google Drive API' in Google Cloud Console (APIs & Services -> Library), wait ~1 minute, then retry.",
    };
  }

  if (
    /invalid_grant|unauthorized_client/i.test(raw) ||
    raw.includes('Google OAuth refresh failed (400)') ||
    raw.includes('Google OAuth refresh failed (401)')
  ) {
    return {
      status: 401,
      message:
        'Google authorization expired or was revoked. Please click Logout and reconnect Google.',
    };
  }

  const upstreamMatch = raw.match(
    /^Google (Sheets API|Drive [^()]+|OAuth [^()]+?) (?:error|failed) \((\d{3})\):/,
  );
  if (upstreamMatch) {
    const code = Number(upstreamMatch[2]);
    const rawDetail =
      errObj?.message ||
      parsed?.error_description ||
      (typeof parsed?.error === 'string' ? parsed.error : '');
    const safeDetail = redactSensitiveText(rawDetail).replace(/\s+/g, ' ').trim().slice(0, 180);
    const status: 400 | 401 | 403 | 502 =
      code === 401 ? 401 : code === 403 ? 403 : code === 400 || code === 404 ? 400 : 502;
    return {
      status,
      message: safeDetail
        ? `Google API error (${code}): ${safeDetail}`
        : `Google API error (${code})`,
    };
  }

  return { status: 500, message: 'Internal server error' };
}

function getRequestOriginFromHeaders(c: Context): string | null {
  const originHeader = c.req.header('Origin');
  if (originHeader) {
    const parsed = parseStrictOrigin(originHeader);
    return parsed ? parsed.origin : 'INVALID';
  }
  const referer = c.req.header('Referer');
  if (referer) {
    try {
      return new URL(referer).origin;
    } catch {
      return 'INVALID';
    }
  }
  return null;
}

export function registerPortalRoutes<
  Env extends {
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore };
  },
>(
  app: Hono<Env>,
  options: { fetchImpl?: typeof fetch; lockOptions?: VaultWriteLockOptions } = {},
) {
  const rawFetch = options.fetchImpl;
  const fetchFn: typeof fetch =
    !rawFetch || rawFetch === globalThis.fetch
      ? (input, init) => globalThis.fetch(input, init)
      : (input, init) => rawFetch(input, init);

  function getPortalContext(c: Context<Env>) {
    const vars = c.var as unknown as {
      keyring?: ServerKeyring;
      trustedBaseUrl?: string;
    };
    const keyring = vars.keyring ?? assertValidWorkerSecrets(c.env).keyring;
    const trustedBaseUrl = vars.trustedBaseUrl ?? resolveTrustedBaseUrl(c, c.env);
    const isHttps = trustedBaseUrl.startsWith('https://');
    const cookieNames = getPortalCookieNames(isHttps);
    return { keyring, trustedBaseUrl, isHttps, cookieNames };
  }

  // CSRF Origin & Sec-Fetch-Site protection on ALL Portal state-changing requests
  app.use('/portal/*', async (c, next) => {
    const method = c.req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      await next();
      return;
    }

    const secFetchSite = c.req.header('Sec-Fetch-Site')?.trim().toLowerCase();
    if (secFetchSite && secFetchSite !== 'same-origin') {
      return c.json({ error: 'Forbidden cross-site request' }, 403);
    }

    const trustedOrigins = getTrustedServerOrigins(c, c.env);
    const reqOrigin = getRequestOriginFromHeaders(c);
    if (reqOrigin === 'INVALID' || (reqOrigin !== null && !trustedOrigins.has(reqOrigin))) {
      return c.json({ error: 'Forbidden origin' }, 403);
    }
    if (reqOrigin === null && secFetchSite !== 'same-origin') {
      return c.json({ error: 'Origin or Sec-Fetch-Site header required' }, 403);
    }

    await next();
  });

  async function readPortalSession(
    c: Context<Env>,
  ): Promise<{ sid: string; session: PortalSessionRecord } | null> {
    const { cookieNames } = getPortalContext(c);
    const cookies = parseCookieHeader(c.req.header('Cookie'));
    const sid = cookies[cookieNames.sid];
    if (!sid) return null;

    const kv = c.get('kv');
    const raw = await kv.get(`bw:portal:sid:${sid}`);
    if (!raw) return null;

    let session: PortalSessionRecord;
    try {
      session = JSON.parse(raw) as PortalSessionRecord;
    } catch {
      await kv.delete(`bw:portal:sid:${sid}`);
      return null;
    }
    if (
      !session.email ||
      !session.csrfToken ||
      typeof session.expiresAt !== 'number' ||
      Date.now() >= session.expiresAt
    ) {
      await kv.delete(`bw:portal:sid:${sid}`);
      return null;
    }
    const currentGen = await getPortalSessionGeneration(kv, session.email);
    if ((session.portalGeneration ?? 1) < currentGen) {
      await kv.delete(`bw:portal:sid:${sid}`);
      return null;
    }
    return { sid, session };
  }

  async function isPortalSessionStillActive(
    kv: KVStore,
    session: PortalSessionRecord,
  ): Promise<boolean> {
    const currentGen = await getPortalSessionGeneration(kv, session.email);
    return (session.portalGeneration ?? 1) >= currentGen;
  }

  async function requirePortalAuth(
    c: Context<Env>,
    opts: { verifyCsrf?: boolean } = {},
  ): Promise<{ sid: string; session: PortalSessionRecord } | Response> {
    const found = await readPortalSession(c);
    if (!found) {
      return c.json({ error: 'Not authenticated' }, 401);
    }
    const { sid, session } = found;

    if (opts.verifyCsrf) {
      const providedCsrf = c.req.header('X-Portal-CSRF')?.trim() ?? '';
      if (!providedCsrf || !constantTimeEqualStrings(providedCsrf, session.csrfToken)) {
        return c.json({ error: 'Invalid or missing CSRF token' }, 403);
      }
    }
    return { sid, session };
  }

  async function getPortalAccessToken(
    c: Context<Env>,
    session: PortalSessionRecord,
  ): Promise<string> {
    const { keyring } = getPortalContext(c);
    const kv = c.get('kv');
    const normalizedEmail = session.email.trim().toLowerCase();
    const refreshToken = await decryptAtRest(
      keyring,
      session.encryptedRefreshToken,
      oauthRefreshAad(normalizedEmail),
      'oauth-rt',
    );
    const { clientId, clientSecret } = await resolveUserOAuthCredentials(
      c.env,
      session,
      keyring,
    );
    const [emailHashFull, ctxHash] = await Promise.all([
      sha256Hex(normalizedEmail),
      sha256Hex(`${normalizedEmail}|${clientId}|${refreshToken}`),
    ]);
    const emailHash = emailHashFull.slice(0, 16);
    const cacheKey = `bw:google:portal-at:v2:${emailHash}:${ctxHash}`;
    const aad = `hugo-bw:google-at:v2:portal:${emailHash}:${ctxHash}`;

    const cached = await kv.get(cacheKey);
    if (cached) {
      if (isEncryptedEnvelope(cached)) {
        try {
          return await decryptAtRest(keyring, cached, aad, 'google-at');
        } catch {
          await kv.compareAndSwap(cacheKey, cached, null);
        }
      } else {
        await kv.compareAndSwap(cacheKey, cached, null);
      }
    }

    const tokenRes = await refreshGoogleAccessToken({
      refreshToken,
      clientId,
      clientSecret,
      fetchImpl: fetchFn,
    });
    const ttl = Math.max(300, tokenRes.expiresIn - 300);
    const encryptedAt = await encryptAtRest(
      keyring,
      tokenRes.accessToken,
      aad,
      'google-at',
    );
    await kv.put(cacheKey, encryptedAt, { expirationTtl: ttl });
    return tokenRes.accessToken;
  }

  async function checkPortalRateLimit(
    c: Context<Env>,
    email: string,
    action: string,
    ipAcctMax: number,
    acctMax: number,
  ): Promise<Response | null> {
    const kv = c.get('kv');
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';
    const emailHash = (await sha256Hex(email.trim().toLowerCase())).slice(0, 16);
    const [ipAcctRl, acctRl] = await Promise.all([
      consumeRateLimitBucket(kv, `bw:rl:${action}:ip_acct:${ipHash}:${emailHash}`, ipAcctMax, 15 * 60),
      consumeRateLimitBucket(kv, `bw:rl:${action}:acct:${emailHash}`, acctMax, 15 * 60),
    ]);
    if (!ipAcctRl.allowed || !acctRl.allowed) {
      c.header(
        'Retry-After',
        String(Math.max(ipAcctRl.retryAfterSeconds, acctRl.retryAfterSeconds)),
      );
      return c.json({ error: 'Too many portal requests. Try again later.' }, 429);
    }
    return null;
  }

  app.get('/portal/assets/portal.css', (c) => {
    c.header('Content-Type', 'text/css; charset=utf-8');
    c.header('Cache-Control', 'public, max-age=300');
    return c.body(PORTAL_CSS);
  });

  app.get('/portal/assets/kdf.js', (c) => {
    c.header('Content-Type', 'application/javascript; charset=utf-8');
    c.header('Cache-Control', 'public, max-age=300');
    return c.body(PORTAL_KDF_JS);
  });

  app.get('/portal/assets/portal.js', (c) => {
    c.header('Content-Type', 'application/javascript; charset=utf-8');
    c.header('Cache-Control', 'public, max-age=300');
    return c.body(PORTAL_JS);
  });

  app.get('/', (c) => {
    c.header('Content-Type', 'text/html; charset=utf-8');
    c.header(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
    );
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
    c.header(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    );
    return c.body(renderPortalHtml());
  });

  app.post('/portal/auth/google/start', async (c) => {
    const kv = c.get('kv');
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';
    const rl = await consumeRateLimitBucket(kv, `bw:rl:oauth:${ipHash}`, 20, 15 * 60);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json({ error: 'Too many OAuth attempts. Try again later.' }, 429);
    }

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = PortalOAuthStartSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ??
            'Google OAuth Client ID / Secret không hợp lệ.',
        },
        400,
      );
    }

    const { keyring, trustedBaseUrl, isHttps, cookieNames } = getPortalContext(c);
    const { clientId, clientSecret } = parsed.data;

    const state = generateRandomToken(24);
    const browserSecret = generateRandomToken(32);
    const codeVerifier = generateRandomToken(32);
    const codeChallenge = await sha256Base64Url(codeVerifier);
    const browserBindingHash = await sha256Hex(`${browserSecret}:${state}`);
    const now = Date.now();

    const [encryptedOAuthClientSecret, encryptedCodeVerifier] = await Promise.all([
      encryptAtRest(keyring, clientSecret, oauthStateSecretAad(state), 'oauth-state'),
      encryptAtRest(keyring, codeVerifier, oauthStatePkceAad(state), 'oauth-pkce'),
    ]);

    const stateRec: OAuthStateRecord = {
      mode: 'byo',
      browserBindingHash,
      encryptedCodeVerifier,
      oauthClientId: clientId,
      encryptedOAuthClientSecret,
      createdAt: now,
      expiresAt: now + OAUTH_STATE_TTL_SEC * 1000,
    };
    await kv.put(`bw:oauth:state:${state}`, JSON.stringify(stateRec), {
      expirationTtl: OAUTH_STATE_TTL_SEC,
    });

    const redirectUri = `${trustedBaseUrl}/portal/auth/google/callback`;
    appendSetCookie(
      c,
      buildCookieHeader(cookieNames.oauthBind, browserSecret, OAUTH_STATE_TTL_SEC, isHttps),
    );
    return c.json({
      authUrl: buildGoogleAuthUrl({ clientId, redirectUri, state, codeChallenge }),
    });
  });

  app.get('/portal/auth/google', async (c) => {
    const kv = c.get('kv');
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';
    const rl = await consumeRateLimitBucket(kv, `bw:rl:oauth:${ipHash}`, 20, 15 * 60);
    if (!rl.allowed) {
      return c.redirect('/?error_code=oauth_rate_limited');
    }

    const clientId = c.env.GOOGLE_OAUTH_CLIENT_ID;
    const clientSecret = c.env.GOOGLE_OAUTH_CLIENT_SECRET;
    if (!clientId || !clientSecret) {
      return c.redirect('/?error_code=oauth_server_disabled');
    }

    const { keyring, trustedBaseUrl, isHttps, cookieNames } = getPortalContext(c);
    const state = generateRandomToken(24);
    const browserSecret = generateRandomToken(32);
    const codeVerifier = generateRandomToken(32);
    const codeChallenge = await sha256Base64Url(codeVerifier);
    const browserBindingHash = await sha256Hex(`${browserSecret}:${state}`);
    const now = Date.now();
    const encryptedCodeVerifier = await encryptAtRest(
      keyring,
      codeVerifier,
      oauthStatePkceAad(state),
      'oauth-pkce',
    );

    const stateRec: OAuthStateRecord = {
      mode: 'server',
      browserBindingHash,
      encryptedCodeVerifier,
      createdAt: now,
      expiresAt: now + OAUTH_STATE_TTL_SEC * 1000,
    };
    await kv.put(`bw:oauth:state:${state}`, JSON.stringify(stateRec), {
      expirationTtl: OAUTH_STATE_TTL_SEC,
    });

    const redirectUri = `${trustedBaseUrl}/portal/auth/google/callback`;
    appendSetCookie(
      c,
      buildCookieHeader(cookieNames.oauthBind, browserSecret, OAUTH_STATE_TTL_SEC, isHttps),
    );
    return c.redirect(buildGoogleAuthUrl({ clientId, redirectUri, state, codeChallenge }));
  });

  app.get('/portal/auth/google/callback', async (c) => {
    const code = c.req.query('code');
    const state = c.req.query('state');
    const oauthErr = c.req.query('error');
    if (oauthErr) {
      return c.redirect('/?error_code=oauth_denied');
    }
    if (!code || !state) {
      return c.redirect('/?error_code=oauth_missing_params');
    }

    const { keyring, trustedBaseUrl, isHttps, cookieNames } = getPortalContext(c);
    const cookies = parseCookieHeader(c.req.header('Cookie'));
    const browserSecret = cookies[cookieNames.oauthBind];
    if (!browserSecret) {
      return c.redirect('/?error_code=oauth_browser_binding_missing');
    }

    const kv = c.get('kv');
    const stateKey = `bw:oauth:state:${state}`;
    const validStateRaw = await kv.get(stateKey);
    if (!validStateRaw) {
      return c.redirect('/?error_code=oauth_state_invalid');
    }

    let stateRec: OAuthStateRecord;
    try {
      stateRec = JSON.parse(validStateRaw) as OAuthStateRecord;
    } catch {
      return c.redirect('/?error_code=oauth_state_invalid');
    }

    if (
      !stateRec.browserBindingHash ||
      !stateRec.encryptedCodeVerifier ||
      typeof stateRec.expiresAt !== 'number' ||
      Date.now() > stateRec.expiresAt
    ) {
      await kv.delete(stateKey);
      return c.redirect('/?error_code=oauth_state_invalid');
    }

    const expectedBindingHash = await sha256Hex(`${browserSecret}:${state}`);
    if (!constantTimeEqualStrings(expectedBindingHash, stateRec.browserBindingHash)) {
      // Do NOT delete valid state on wrong browser cookie (prevents pre-auth state DoS)
      return c.redirect('/?error_code=oauth_browser_mismatch');
    }

    // Consume state atomically (single-use)
    const consumed = await kv.compareAndSwap(stateKey, validStateRaw, null);
    if (!consumed) {
      return c.redirect('/?error_code=oauth_state_used');
    }

    let clientId = c.env.GOOGLE_OAUTH_CLIENT_ID ?? '';
    let clientSecret = c.env.GOOGLE_OAUTH_CLIENT_SECRET ?? '';
    if (stateRec.mode === 'byo') {
      if (!stateRec.oauthClientId || !stateRec.encryptedOAuthClientSecret) {
        return c.redirect('/?error_code=oauth_byo_missing');
      }
      clientId = stateRec.oauthClientId;
      clientSecret = await decryptAtRest(
        keyring,
        stateRec.encryptedOAuthClientSecret,
        oauthStateSecretAad(state),
        'oauth-state',
      );
    }

    const codeVerifier = await decryptAtRest(
      keyring,
      stateRec.encryptedCodeVerifier,
      oauthStatePkceAad(state),
      'oauth-pkce',
    );
    const redirectUri = `${trustedBaseUrl}/portal/auth/google/callback`;

    let exchanged: Awaited<ReturnType<typeof exchangeGoogleAuthCode>>;
    try {
      exchanged = await exchangeGoogleAuthCode({
        code,
        redirectUri,
        clientId,
        clientSecret,
        codeVerifier,
        fetchImpl: fetchFn,
      });
    } catch (err) {
      const msg = err instanceof Error ? redactSensitiveText(err.message) : 'OAuth exchange failed';
      if (/not verified/i.test(msg)) {
        return c.redirect('/?error_code=oauth_email_unverified');
      }
      return c.redirect('/?error_code=oauth_exchange_failed');
    }

    if (!isEmailAllowedForPortal(exchanged.email, c.env)) {
      return c.redirect('/?error_code=oauth_email_not_allowed');
    }

    const initialBinding = await getUserStorageBinding(kv, exchanged.email);
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';

    const cbResult = await withVaultWriteLock(
      kv,
      {
        email: exchanged.email,
        userId: initialBinding?.userId,
        spreadsheetIds: initialBinding?.spreadsheetId ? [initialBinding.spreadsheetId] : [],
      },
      async (): Promise<{
        errorCode?: string;
        warningCode?: string;
        encryptedRefreshToken?: string;
        encryptedOAuthClientSecret?: string;
        nextOAuthClientId?: string;
        portalGeneration?: number;
      }> => {
        const [existingBinding, disconnectedRec, subOwnerEmail, portalGeneration] =
          await Promise.all([
            getUserStorageBinding(kv, exchanged.email),
            getDisconnectedVault(kv, exchanged.email),
            kv.get(`bw:binding:sub:${exchanged.sub}`),
            getPortalSessionGeneration(kv, exchanged.email),
          ]);

        if (
          (existingBinding?.googleSub && existingBinding.googleSub !== exchanged.sub) ||
          (disconnectedRec?.googleSub && disconnectedRec.googleSub !== exchanged.sub)
        ) {
          await recordSecurityAudit({
            kv,
            event: 'OAUTH_SUB_MISMATCH',
            subjectEmailOrId: exchanged.email,
            deviceId: 'portal',
            ipHash,
            status: 'ALERT',
            detail: 'binding_sub_mismatch',
          });
          return { errorCode: 'oauth_sub_mismatch' };
        }

        if (subOwnerEmail && subOwnerEmail.trim().toLowerCase() !== exchanged.email) {
          await recordSecurityAudit({
            kv,
            event: 'OAUTH_SUB_MISMATCH',
            subjectEmailOrId: exchanged.email,
            deviceId: 'portal',
            ipHash,
            status: 'ALERT',
            detail: 'sub_bound_to_other_email',
          });
          return { errorCode: 'oauth_sub_bound_other_email' };
        }

        const nextOAuthClientId = stateRec.mode === 'byo' ? clientId : undefined;
        const sameOAuthClient =
          existingBinding !== null &&
          (existingBinding.oauthClientId ?? '') === (nextOAuthClientId ?? '');

        let encryptedRefreshToken = sameOAuthClient
          ? existingBinding.encryptedRefreshToken
          : undefined;
        if (exchanged.refreshToken) {
          encryptedRefreshToken = await encryptAtRest(
            keyring,
            exchanged.refreshToken,
            oauthRefreshAad(exchanged.email),
            'oauth-rt',
          );
        }

        if (!encryptedRefreshToken) {
          return { errorCode: 'oauth_missing_refresh_token' };
        }

        const encryptedOAuthClientSecret =
          stateRec.mode === 'byo'
            ? await encryptAtRest(
                keyring,
                clientSecret,
                oauthClientSecretAad(exchanged.email),
                'oauth-cs',
              )
            : undefined;

        let warningCode: string | undefined;
        if (existingBinding) {
          if (isPendingLegacyOwnerVerification(existingBinding)) {
            await recordSecurityAudit({
              kv,
              event: 'OAUTH_LEGACY_SUB_PENDING',
              subjectEmailOrId: exchanged.email,
              deviceId: 'portal',
              ipHash,
              status: 'ALERT',
            });
            warningCode = 'oauth_legacy_sub_pending';
          } else {
            const hasWriteAccess = await canWriteSheetWithToken(
              exchanged.accessToken,
              existingBinding.spreadsheetId,
              fetchFn,
            );
            if (!hasWriteAccess) {
              await recordSecurityAudit({
                kv,
                event: 'OAUTH_RECONNECT_SHEET_NOT_WRITABLE',
                subjectEmailOrId: exchanged.email,
                deviceId: 'portal',
                ipHash,
                status: 'ALERT',
                detail: `sheet:${existingBinding.spreadsheetId}`,
              });
              warningCode = 'oauth_sheet_not_writable_preserved';
            } else {
              await saveUserStorageBinding(kv, {
                ...existingBinding,
                googleSub: exchanged.sub,
                oauthClientId: nextOAuthClientId,
                encryptedOAuthClientSecret:
                  nextOAuthClientId !== undefined
                    ? encryptedOAuthClientSecret
                    : undefined,
                encryptedRefreshToken,
                updatedAt: new Date().toISOString(),
              });
              await clearAllPortalAccessTokenCaches(kv, exchanged.email);
            }
          }
        }

        return {
          warningCode,
          encryptedRefreshToken,
          encryptedOAuthClientSecret,
          nextOAuthClientId,
          portalGeneration,
        };
      },
      options.lockOptions,
    );

    if (cbResult.errorCode) {
      return c.redirect(`/?error_code=${encodeURIComponent(cbResult.errorCode)}`);
    }

    // Rotate any pre-existing Portal SID
    const oldSid = cookies[cookieNames.sid];
    if (oldSid) {
      await kv.delete(`bw:portal:sid:${oldSid}`);
    }

    const sid = generateRandomToken(24);
    const csrfToken = generateRandomToken(32);
    const now = Date.now();
    const session: PortalSessionRecord = {
      sessionId: sid,
      email: exchanged.email,
      googleSub: exchanged.sub,
      csrfToken,
      portalGeneration: cbResult.portalGeneration ?? 1,
      oauthClientId: cbResult.nextOAuthClientId,
      encryptedOAuthClientSecret: cbResult.encryptedOAuthClientSecret,
      encryptedRefreshToken: cbResult.encryptedRefreshToken!,
      createdAt: now,
      expiresAt: now + PORTAL_SESSION_TTL_SEC * 1000,
    };
    await kv.put(`bw:portal:sid:${sid}`, JSON.stringify(session), {
      expirationTtl: PORTAL_SESSION_TTL_SEC,
    });

    await recordSecurityAudit({
      kv,
      event: 'PORTAL_OAUTH_LOGIN',
      subjectEmailOrId: exchanged.email,
      deviceId: 'portal',
      ipHash,
      status: 'SUCCESS',
      detail: `mode:${stateRec.mode}`,
    });

    appendSetCookie(c, buildCookieHeader(cookieNames.oauthBind, '', 0, isHttps));
    appendSetCookie(c, buildCookieHeader(cookieNames.sid, sid, PORTAL_SESSION_TTL_SEC, isHttps));
    return c.redirect(
      cbResult.warningCode
        ? `/?warning_code=${encodeURIComponent(cbResult.warningCode)}`
        : '/',
    );
  });

  app.get('/portal/api/me', async (c) => {
    const serverOAuthEnabled = Boolean(
      c.env.GOOGLE_OAUTH_CLIENT_ID && c.env.GOOGLE_OAUTH_CLIENT_SECRET,
    );
    const backupServerUrl = c.env.BACKUP_SERVER_URL?.trim() || null;

    const found = await readPortalSession(c);
    if (!found) {
      return c.json({
        authenticated: false,
        serverOAuthEnabled,
        backupServerUrl,
      });
    }
    const { session } = found;
    const { keyring } = getPortalContext(c);
    const kv = c.get('kv');
    const [binding, disconnectedRec] = await Promise.all([
      getUserStorageBinding(kv, session.email),
      getDisconnectedVault(kv, session.email),
    ]);

    const safeBinding = binding
      ? {
          email: binding.email,
          userId: binding.userId,
          provider: binding.provider,
          spreadsheetId: binding.spreadsheetId,
          spreadsheetName: binding.spreadsheetName,
          folderId: binding.folderId,
          folderName: binding.folderName,
          oauthMode: binding.oauthClientId ? 'byo' : 'server',
          createdAt: binding.createdAt,
          updatedAt: binding.updatedAt,
        }
      : null;

    const oauthMode = session.oauthClientId ? 'byo' : 'server';
    const oauthClientIdPreview = session.oauthClientId
      ? `${session.oauthClientId.slice(0, 16)}...`
      : null;

    let registration:
      | { registered: boolean; code: string | null; expiresAt: number | null }
      | null = null;
    if (binding) {
      if (binding.userId) {
        registration = { registered: true, code: null, expiresAt: null };
      } else {
        const active = await getActiveRegistrationCode(
          kv,
          keyring,
          session.email,
        );
        registration = {
          registered: false,
          code: active?.code ?? null,
          expiresAt: active?.expiresAt ?? null,
        };
      }
    }

    c.header('Cache-Control', 'no-store');
    return c.json({
      authenticated: true,
      email: session.email,
      csrfToken: session.csrfToken,
      oauthMode,
      oauthClientIdPreview,
      serverOAuthEnabled,
      backupServerUrl,
      needsSubVerification: Boolean(binding?.userId && !binding.googleSub),
      disconnectedVault: Boolean(!binding && disconnectedRec?.userId),
      oauthClientMismatch: Boolean(
        binding && (binding.oauthClientId ?? '') !== (session.oauthClientId ?? ''),
      ),
      binding: safeBinding,
      registration,
      pickerConfig: {
        enabled: Boolean(
          c.env.GOOGLE_PICKER_API_KEY &&
            (session.oauthClientId || c.env.GOOGLE_OAUTH_CLIENT_ID),
        ),
        apiKey: c.env.GOOGLE_PICKER_API_KEY || undefined,
        clientId: session.oauthClientId || c.env.GOOGLE_OAUTH_CLIENT_ID || undefined,
        appId: c.env.GOOGLE_APP_ID || undefined,
      },
    });
  });

  app.get('/portal/api/drive/folders', async (c) => {
    const auth = await requirePortalAuth(c);
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_drive', 60, 120);
    if (rlRes) return rlRes;
    const binding = await getUserStorageBinding(c.get('kv'), auth.session.email);
    const accessErr = checkPortalBindingAccess(auth.session, binding);
    if (accessErr) {
      return c.json({ error: accessErr }, 403);
    }
    const accessToken = await getPortalAccessToken(c, auth.session);
    const folders = await listDriveFolders(accessToken, fetchFn);
    return c.json({ folders });
  });

  app.get('/portal/api/drive/sheets', async (c) => {
    const auth = await requirePortalAuth(c);
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_drive', 60, 120);
    if (rlRes) return rlRes;
    const binding = await getUserStorageBinding(c.get('kv'), auth.session.email);
    const accessErr = checkPortalBindingAccess(auth.session, binding);
    if (accessErr) {
      return c.json({ error: accessErr }, 403);
    }
    const accessToken = await getPortalAccessToken(c, auth.session);
    const sheets = await listDriveSpreadsheets(accessToken, fetchFn);
    return c.json({ sheets });
  });

  app.post('/portal/api/drive/create-vault', async (c) => {
    const auth = await requirePortalAuth(c, { verifyCsrf: true });
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_mutate', 20, 30);
    if (rlRes) return rlRes;
    const kv = c.get('kv');
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = PortalCreateVaultSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? 'Invalid request payload' },
        400,
      );
    }
    const body = parsed.data;
    const { keyring } = getPortalContext(c);

    const existing = await getUserStorageBinding(kv, auth.session.email);
    const createAccessErr = checkPortalBindingAccess(auth.session, existing);
    if (createAccessErr) {
      await recordSecurityAudit({
        kv,
        event: 'OAUTH_SUB_MISMATCH',
        subjectEmailOrId: auth.session.email,
        deviceId: 'portal',
        ipHash,
        status: 'ALERT',
        detail: isPendingLegacyOwnerVerification(existing)
          ? 'create_vault_pending_owner_verify'
          : 'create_vault_sub_mismatch',
      });
      return c.json({ error: createAccessErr }, 403);
    }
    const accessToken = await getPortalAccessToken(c, auth.session);
    const runCreateVault = async (priorBinding: UserStorageBinding | null) => {
      const disconnectedRec = await getDisconnectedVault(kv, auth.session.email);
      if (
        disconnectedRec?.googleSub &&
        (!auth.session.googleSub ||
          !constantTimeEqualStrings(disconnectedRec.googleSub, auth.session.googleSub))
      ) {
        return c.json(
          { error: 'Google account identity (sub) mismatch for disconnected vault.' },
          403,
        );
      }
      const priorUserId = priorBinding?.userId ?? disconnectedRec?.userId;
      if (priorUserId) {
        if (!body.confirmNewVault || !body.masterPasswordHash) {
          return c.json(
            {
              error:
                'Account is already registered. Rebinding to a new Sheet requires confirmNewVault=true and valid masterPasswordHash.',
            },
            403,
          );
        }
        const verifyBinding: UserStorageBinding = priorBinding ?? {
          email: auth.session.email,
          googleSub: disconnectedRec?.googleSub,
          userId: disconnectedRec!.userId,
          provider: 'google-oauth',
          spreadsheetId: disconnectedRec!.lastSpreadsheetId,
          spreadsheetName: 'Disconnected Vault',
          createdAt: disconnectedRec!.disconnectedAt,
          updatedAt: disconnectedRec!.disconnectedAt,
        };
        const { user: existingUser, adapter: oldAdapter } =
          await readActiveSheetUserWithFallback({
            env: c.env,
            kv,
            keyring,
            session: auth.session,
            binding: verifyBinding,
            encKey: c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? keyring : undefined,
            fetchFn,
          });
        if (
          !existingUser ||
          existingUser.id !== priorUserId ||
          !(await verifyMasterPasswordServer(
            body.masterPasswordHash,
            existingUser.masterPasswordSalt,
            existingUser.masterPasswordHash,
          ))
        ) {
          await recordSecurityAudit({
            kv,
            storage: oldAdapter,
            event: 'STORAGE_REBIND_FAILED',
            subjectEmailOrId: auth.session.email,
            deviceId: 'portal',
            ipHash,
            status: 'FAILURE',
            detail: 'create_vault_pw_mismatch',
          });
          return c.json({ error: 'Invalid masterPasswordHash for storage rebind' }, 403);
        }
      }

      let targetFolderId = body.folderId || undefined;
      let targetFolderName: string | undefined;

      if (targetFolderId) {
        const folderMeta = await getDriveFileMetadata(
          accessToken,
          targetFolderId,
          fetchFn,
        );
        targetFolderName = folderMeta.name;
      } else if (body.folderName) {
        const createdFolder = await createDriveFolder(
          accessToken,
          body.folderName,
          undefined,
          fetchFn,
        );
        targetFolderId = createdFolder.id;
        targetFolderName = createdFolder.name;
      }

      const sheetTitle = body.sheetName || 'Bitwarden_Vault';
      const createdSheet = await createDriveSpreadsheet(
        accessToken,
        sheetTitle,
        targetFolderId,
        fetchFn,
      );

      const refreshToken = await decryptAtRest(
        keyring,
        auth.session.encryptedRefreshToken,
        oauthRefreshAad(auth.session.email),
        'oauth-rt',
      );
      const encKey =
        c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? keyring : undefined;
      const oauth = await resolveUserOAuthCredentials(c.env, auth.session, keyring);

      const adapter = new GoogleSheetsBitwardenAdapter({
        authMode: 'oauth-refresh',
        oauthClientId: oauth.clientId,
        oauthClientSecret: oauth.clientSecret,
        refreshToken,
        userEmail: auth.session.email,
        spreadsheetId: createdSheet.id,
        kv,
        serverEncKey: encKey,
        allowPlaintextDev: !encKey && c.env.ALLOW_UNENCRYPTED_SHEET_IN_DEV === 'true',
        fetchImpl: fetchFn,
      });
      await adapter.ensureSchema();

      if (priorUserId) {
        await revokeAllUserSessions(kv, priorUserId, { clearRemembered2fa: true });
        await kv.delete(`bw:binding:uid:${priorUserId}`);
        await kv.delete(`bw:revision_date:${priorUserId}`);
      }
      await kv.delete(disconnectedVaultKey(auth.session.email));
      await clearAllPortalAccessTokenCaches(kv, auth.session.email);

      const nowIso = new Date().toISOString();
      const binding: UserStorageBinding = {
        email: auth.session.email,
        googleSub:
          priorBinding?.googleSub ??
          disconnectedRec?.googleSub ??
          auth.session.googleSub,
        userId: undefined,
        provider: 'google-oauth',
        spreadsheetId: createdSheet.id,
        spreadsheetName: createdSheet.name,
        folderId: targetFolderId,
        folderName: targetFolderName,
        oauthClientId: auth.session.oauthClientId,
        encryptedOAuthClientSecret: auth.session.encryptedOAuthClientSecret,
        encryptedRefreshToken: auth.session.encryptedRefreshToken,
        createdAt: priorBinding?.createdAt ?? nowIso,
        updatedAt: nowIso,
      };
      await saveUserStorageBinding(kv, binding);

      await recordSecurityAudit({
        kv,
        storage: adapter,
        event: priorUserId ? 'STORAGE_BINDING_CHANGED' : 'STORAGE_BOUND',
        subjectEmailOrId: auth.session.email,
        deviceId: 'portal',
        ipHash,
        status: 'SUCCESS',
        detail: `sheet:${createdSheet.id}`,
      });

      const registration = {
        registered: false,
        ...(await issueRegistrationCode(
          kv,
          keyring,
          auth.session.email,
          await getClientIpHash(c),
        )),
      };

      return c.json({
        ok: true,
        binding: {
          email: binding.email,
          spreadsheetId: binding.spreadsheetId,
          spreadsheetName: binding.spreadsheetName,
          folderId: binding.folderId,
          folderName: binding.folderName,
        },
        registration,
      });
    };

    if (existing?.userId) {
      return withVaultWriteLock(
        kv,
        {
          email: auth.session.email,
          userId: existing.userId,
          spreadsheetIds: [existing.spreadsheetId],
        },
        async () => {
          if (!(await isPortalSessionStillActive(kv, auth.session))) {
            return c.json({ error: 'Not authenticated' }, 401);
          }
          const freshExisting = await getUserStorageBinding(kv, auth.session.email);
          const lockAccessErr = checkPortalBindingAccess(auth.session, freshExisting);
          if (lockAccessErr) {
            return c.json({ error: lockAccessErr }, 403);
          }
          return runCreateVault(freshExisting);
        },
        options.lockOptions,
      );
    }
    return withVaultWriteLock(
      kv,
      { email: auth.session.email },
      async () => {
        if (!(await isPortalSessionStillActive(kv, auth.session))) {
          return c.json({ error: 'Not authenticated' }, 401);
        }
        const freshExisting = await getUserStorageBinding(kv, auth.session.email);
        const lockAccessErr = checkPortalBindingAccess(auth.session, freshExisting);
        if (lockAccessErr) {
          return c.json({ error: lockAccessErr }, 403);
        }
        return runCreateVault(freshExisting);
      },
      options.lockOptions,
    );
  });

  app.post('/portal/api/drive/select-sheet', async (c) => {
    const auth = await requirePortalAuth(c, { verifyCsrf: true });
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_mutate', 20, 30);
    if (rlRes) return rlRes;
    const kv = c.get('kv');
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = PortalSelectSheetSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? 'spreadsheetId is required' },
        400,
      );
    }
    const { spreadsheetId, masterPasswordHash } = parsed.data;
    const { keyring } = getPortalContext(c);

    const initialExisting = await getUserStorageBinding(kv, auth.session.email);
    const selectAccessErr = checkPortalBindingAccess(auth.session, initialExisting);
    if (selectAccessErr) {
      await recordSecurityAudit({
        kv,
        event: 'OAUTH_SUB_MISMATCH',
        subjectEmailOrId: auth.session.email,
        deviceId: 'portal',
        ipHash,
        status: 'ALERT',
        detail: isPendingLegacyOwnerVerification(initialExisting)
          ? 'select_sheet_pending_owner_verify'
          : 'select_sheet_sub_mismatch',
      });
      return c.json({ error: selectAccessErr }, 403);
    }

    const accessToken = await getPortalAccessToken(c, auth.session);
    const meta = await getDriveFileMetadata(accessToken, spreadsheetId, fetchFn);
    if (meta.mimeType !== DRIVE_SHEET_MIME) {
      return c.json({ error: 'Selected file is not a Google Spreadsheet' }, 400);
    }
    if (meta.trashed === true || meta.capabilities?.canEdit === false) {
      return c.json(
        { error: 'Selected Google Sheet is not writable with the connected OAuth credentials.' },
        403,
      );
    }

    let folderId: string | undefined;
    let folderName: string | undefined;
    if (meta.parents && meta.parents.length > 0) {
      folderId = meta.parents[0];
      try {
        const parentMeta = await getDriveFileMetadata(
          accessToken,
          folderId!,
          fetchFn,
        );
        folderName = parentMeta.name;
      } catch {
        // Parent folder metadata may not be shared under drive.file scope
      }
    }

    const encKey =
      c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? keyring : undefined;
    const oauth = await resolveUserOAuthCredentials(c.env, auth.session, keyring);
    const refreshToken = await decryptAtRest(
      keyring,
      auth.session.encryptedRefreshToken,
      oauthRefreshAad(auth.session.email),
      'oauth-rt',
    );
    const adapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'oauth-refresh',
      oauthClientId: oauth.clientId,
      oauthClientSecret: oauth.clientSecret,
      refreshToken,
      userEmail: auth.session.email,
      spreadsheetId: meta.id,
      kv,
      serverEncKey: encKey,
      allowPlaintextDev: !encKey && c.env.ALLOW_UNENCRYPTED_SHEET_IN_DEV === 'true',
      fetchImpl: fetchFn,
    });

    const runSelectSheet = async (existing: UserStorageBinding | null) => {
      const disconnectedRec = await getDisconnectedVault(kv, auth.session.email);
      if (
        disconnectedRec?.googleSub &&
        (!auth.session.googleSub ||
          !constantTimeEqualStrings(disconnectedRec.googleSub, auth.session.googleSub))
      ) {
        return c.json(
          { error: 'Google account identity (sub) mismatch for disconnected vault.' },
          403,
        );
      }

      const isReconnectingDisconnected =
        !existing && Boolean(disconnectedRec?.userId);
      const isRebindToDifferentSheet =
        Boolean(existing?.userId) && existing!.spreadsheetId !== meta.id;
      const isOAuthSwitchOnSameRegisteredSheet =
        Boolean(existing?.userId) &&
        existing!.spreadsheetId === meta.id &&
        (existing!.oauthClientId ?? '') !== (auth.session.oauthClientId ?? '');

      if (
        isReconnectingDisconnected ||
        isRebindToDifferentSheet ||
        isOAuthSwitchOnSameRegisteredSheet
      ) {
        if (!masterPasswordHash) {
          return c.json(
            {
              error:
                'Rebinding a registered account or switching OAuth client requires masterPasswordHash verification.',
            },
            403,
          );
        }

        if (isReconnectingDisconnected) {
          const disc = disconnectedRec!;
          const isSameLastSheet = meta.id === disc.lastSpreadsheetId;
          await adapter.ensureSchema();
          const targetUser = await adapter.getUserByEmail(auth.session.email);
          let verifiedUser: BwUserRecord | null = null;
          let auditAdapter: GoogleSheetsBitwardenAdapter = adapter;
          if (!isSameLastSheet) {
            try {
              const lastAdapter = new GoogleSheetsBitwardenAdapter({
                authMode: 'oauth-refresh',
                oauthClientId: oauth.clientId,
                oauthClientSecret: oauth.clientSecret,
                refreshToken,
                userEmail: auth.session.email,
                spreadsheetId: disc.lastSpreadsheetId,
                kv,
                serverEncKey: encKey,
                allowPlaintextDev:
                  !encKey && c.env.ALLOW_UNENCRYPTED_SHEET_IN_DEV === 'true',
                fetchImpl: fetchFn,
              });
              const lastUser = await lastAdapter.getUserByEmail(auth.session.email);
              if (lastUser) {
                verifiedUser = lastUser;
                auditAdapter = lastAdapter;
                if (
                  !targetUser ||
                  targetUser.id !== disc.userId ||
                  targetUser.email.trim().toLowerCase() !== auth.session.email
                ) {
                  return c.json(
                    {
                      error:
                        'Target Sheet user identity does not match the disconnected vault owner.',
                    },
                    403,
                  );
                }
                const [curF, tgtF, curC, tgtC] = await Promise.all([
                  lastAdapter.listFolders(disc.userId),
                  adapter.listFolders(disc.userId),
                  lastAdapter.listCiphers(disc.userId),
                  adapter.listCiphers(disc.userId),
                ]);
                if (
                  !assertTargetVaultParity(curF, tgtF, curC, tgtC) ||
                  (targetUser.authGeneration ?? 1) < (lastUser.authGeneration ?? 1) ||
                  targetUser.securityStamp !== lastUser.securityStamp ||
                  targetUser.masterPasswordHash !== lastUser.masterPasswordHash ||
                  targetUser.revisionDate < lastUser.revisionDate
                ) {
                  return c.json(
                    {
                      error:
                        'Target Sheet is missing folders/ciphers or has older versions than the previous Sheet.',
                    },
                    409,
                  );
                }
              }
            } catch (err) {
              if (err instanceof StorageIntegrityError) {
                throw err;
              }
            }
          }
          if (!verifiedUser) {
            verifiedUser = targetUser;
          }
          if (
            !verifiedUser ||
            verifiedUser.id !== disc.userId ||
            !(await verifyMasterPasswordServer(
              masterPasswordHash,
              verifiedUser.masterPasswordSalt,
              verifiedUser.masterPasswordHash,
            ))
          ) {
            await recordSecurityAudit({
              kv,
              storage: auditAdapter,
              event: 'STORAGE_REBIND_FAILED',
              subjectEmailOrId: auth.session.email,
              deviceId: 'portal',
              ipHash,
              status: 'FAILURE',
              detail: 'disconnected_rebind_pw_mismatch',
            });
            return c.json(
              { error: 'Disconnected vault owner verification failed; rebind rejected.' },
              403,
            );
          }
        } else {
          const { user: currentUser, adapter: currentAdapter } =
            await readActiveSheetUserWithFallback({
              env: c.env,
              kv,
              keyring,
              session: auth.session,
              binding: existing!,
              encKey,
              fetchFn,
            });
          if (
            !currentUser ||
            currentUser.id !== existing!.userId ||
            !(await verifyMasterPasswordServer(
              masterPasswordHash,
              currentUser.masterPasswordSalt,
              currentUser.masterPasswordHash,
            ))
          ) {
            await recordSecurityAudit({
              kv,
              storage: currentAdapter,
              event: 'STORAGE_REBIND_FAILED',
              subjectEmailOrId: auth.session.email,
              deviceId: 'portal',
              ipHash,
              status: 'FAILURE',
              detail: 'current_sheet_pw_mismatch',
            });
            return c.json(
              {
                error:
                  'Current Sheet Master Password verification failed; rebind rejected.',
              },
              403,
            );
          }

          if (isRebindToDifferentSheet) {
            await adapter.ensureSchema();
            const targetUser = await adapter.getUserByEmail(auth.session.email);
            if (
              !targetUser ||
              targetUser.id !== existing!.userId ||
              targetUser.email.trim().toLowerCase() !== auth.session.email
            ) {
              await recordSecurityAudit({
                kv,
                storage: currentAdapter,
                event: 'STORAGE_REBIND_FAILED',
                subjectEmailOrId: auth.session.email,
                deviceId: 'portal',
                ipHash,
                status: 'FAILURE',
                detail: 'target_sheet_identity_mismatch',
              });
              return c.json(
                {
                  error:
                    'Target Sheet user identity does not match the registered vault owner.',
                },
                403,
              );
            }

            const [currentFolders, targetFolders, currentCiphers, targetCiphers] =
              await Promise.all([
                currentAdapter.listFolders(existing!.userId!),
                adapter.listFolders(existing!.userId!),
                currentAdapter.listCiphers(existing!.userId!),
                adapter.listCiphers(existing!.userId!),
              ]);

            const vaultParityOk = assertTargetVaultParity(
              currentFolders,
              targetFolders,
              currentCiphers,
              targetCiphers,
            );

            if (
              (targetUser.authGeneration ?? 1) < (currentUser.authGeneration ?? 1) ||
              targetUser.securityStamp !== currentUser.securityStamp ||
              targetUser.masterPasswordHash !== currentUser.masterPasswordHash ||
              targetUser.revisionDate < currentUser.revisionDate ||
              !vaultParityOk
            ) {
              await recordSecurityAudit({
                kv,
                storage: currentAdapter,
                event: 'STORAGE_REBIND_STALE_REJECTED',
                subjectEmailOrId: auth.session.email,
                deviceId: 'portal',
                ipHash,
                status: 'ALERT',
                detail: `target:${meta.id}`,
              });
              return c.json(
                {
                  error:
                    'Target Sheet is missing folders/ciphers or has older versions than the active Sheet.',
                },
                409,
              );
            }
          }
        }
      }

      if (!isRebindToDifferentSheet && !isReconnectingDisconnected) {
        await adapter.ensureSchema();
      }
      const hasWriteAccess = await canWriteSheetWithToken(accessToken, meta.id, fetchFn);
      if (!hasWriteAccess) {
        return c.json(
          { error: 'Selected Google Sheet is not writable with the connected OAuth credentials.' },
          403,
        );
      }

      if (
        (existing?.userId && existing.spreadsheetId !== meta.id) ||
        (existing?.userId &&
          existing.spreadsheetId === meta.id &&
          (existing.oauthClientId ?? '') !== (auth.session.oauthClientId ?? ''))
      ) {
        await revokeAllUserSessions(kv, existing.userId, { clearRemembered2fa: true });
      }
      const targetUser = await adapter.getUserByEmail(auth.session.email);
      const resolvedUserId =
        targetUser?.id ?? existing?.userId ?? disconnectedRec?.userId;
      const nowIso = new Date().toISOString();
      const binding: UserStorageBinding = {
        email: auth.session.email,
        googleSub:
          existing?.googleSub ??
          disconnectedRec?.googleSub ??
          auth.session.googleSub,
        userId: resolvedUserId,
        provider: 'google-oauth',
        spreadsheetId: meta.id,
        spreadsheetName: meta.name,
        folderId,
        folderName,
        oauthClientId: auth.session.oauthClientId,
        encryptedOAuthClientSecret: auth.session.encryptedOAuthClientSecret,
        encryptedRefreshToken: auth.session.encryptedRefreshToken,
        createdAt: existing?.createdAt ?? nowIso,
        updatedAt: nowIso,
      };
      await saveUserStorageBinding(kv, binding);
      await kv.delete(disconnectedVaultKey(auth.session.email));
      await clearAllPortalAccessTokenCaches(kv, auth.session.email);

      await recordSecurityAudit({
        kv,
        storage: adapter,
        event:
          isRebindToDifferentSheet || isReconnectingDisconnected
            ? 'STORAGE_BINDING_CHANGED'
            : 'STORAGE_BOUND',
        subjectEmailOrId: auth.session.email,
        deviceId: 'portal',
        ipHash,
        status: 'SUCCESS',
        detail: `sheet:${meta.id}`,
      });

      const registration = binding.userId
        ? { registered: true, code: null, expiresAt: null }
        : {
            registered: false,
            ...(await issueRegistrationCode(
              kv,
              keyring,
              auth.session.email,
              await getClientIpHash(c),
            )),
          };

      return c.json({
        ok: true,
        binding: {
          email: binding.email,
          spreadsheetId: binding.spreadsheetId,
          spreadsheetName: binding.spreadsheetName,
          folderId: binding.folderId,
          folderName: binding.folderName,
        },
        registration,
      });
    };

    return withVaultWriteLock(
      kv,
      {
        email: auth.session.email,
        userId: initialExisting?.userId,
        spreadsheetIds: [initialExisting?.spreadsheetId, meta.id],
      },
      async () => {
        if (!(await isPortalSessionStillActive(kv, auth.session))) {
          return c.json({ error: 'Not authenticated' }, 401);
        }
        const freshExisting = await getUserStorageBinding(kv, auth.session.email);
        const lockAccessErr = checkPortalBindingAccess(auth.session, freshExisting);
        if (lockAccessErr) {
          return c.json({ error: lockAccessErr }, 403);
        }
        return runSelectSheet(freshExisting);
      },
      options.lockOptions,
    );
  });

  app.post('/portal/api/registration-code', async (c) => {
    const auth = await requirePortalAuth(c, { verifyCsrf: true });
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_regcode', 20, 30);
    if (rlRes) return rlRes;
    const kv = c.get('kv');
    const [binding, disconnectedRec] = await Promise.all([
      getUserStorageBinding(kv, auth.session.email),
      getDisconnectedVault(kv, auth.session.email),
    ]);
    if (!binding) {
      return c.json(
        {
          error: disconnectedRec?.userId
            ? 'Disconnected vault requires owner verification when reconnecting.'
            : 'Connect a Google Sheet first.',
        },
        400,
      );
    }
    const accessErr = checkPortalBindingAccess(auth.session, binding);
    if (accessErr) {
      return c.json({ error: accessErr }, 403);
    }
    if (binding.userId) {
      return c.json(
        { error: 'Bitwarden account is already registered for this email.' },
        409,
      );
    }
    const { keyring } = getPortalContext(c);
    const reg = await issueRegistrationCode(
      kv,
      keyring,
      auth.session.email,
      await getClientIpHash(c),
    );
    return c.json({
      ok: true,
      registration: {
        registered: false,
        code: reg.code,
        expiresAt: reg.expiresAt,
      },
    });
  });

  app.get('/portal/api/hint', async (c) => {
    const auth = await requirePortalAuth(c);
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_hint', 30, 60);
    if (rlRes) return rlRes;
    const kv = c.get('kv');
    const binding = await getUserStorageBinding(kv, auth.session.email);
    if (!binding) {
      return c.json({ error: 'Connect a Google Sheet first.' }, 400);
    }
    const hintAccessErr = checkPortalBindingAccess(auth.session, binding);
    if (hintAccessErr) {
      return c.json({ error: hintAccessErr }, 403);
    }
    const { keyring } = getPortalContext(c);
    const encKey =
      c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? keyring : undefined;
    const { user } = await readActiveSheetUserWithFallback({
      env: c.env,
      kv,
      keyring,
      session: auth.session,
      binding,
      encKey,
      fetchFn,
    });

    c.header('Cache-Control', 'no-store');
    return c.json({
      registered: Boolean(user),
      hint: user?.masterPasswordHint ?? null,
    });
  });

  app.get('/portal/api/owner/kdf', async (c) => {
    const auth = await requirePortalAuth(c);
    if (auth instanceof Response) return auth;
    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_kdf', 30, 60);
    if (rlRes) return rlRes;
    const kv = c.get('kv');

    const [binding, disconnectedRec] = await Promise.all([
      getUserStorageBinding(kv, auth.session.email),
      getDisconnectedVault(kv, auth.session.email),
    ]);
    const targetBinding: UserStorageBinding | null = binding?.userId
      ? binding
      : disconnectedRec?.userId
        ? {
            email: auth.session.email,
            googleSub: disconnectedRec.googleSub,
            userId: disconnectedRec.userId,
            provider: 'google-oauth',
            spreadsheetId: disconnectedRec.lastSpreadsheetId,
            spreadsheetName: 'Disconnected Vault',
            createdAt: disconnectedRec.disconnectedAt,
            updatedAt: disconnectedRec.disconnectedAt,
          }
        : null;
    if (!targetBinding || !targetBinding.userId) {
      return c.json({ error: 'No registered vault binding found.' }, 404);
    }
    if (
      targetBinding.googleSub &&
      (!auth.session.googleSub ||
        !constantTimeEqualStrings(targetBinding.googleSub, auth.session.googleSub))
    ) {
      return c.json({ error: 'Google account identity (sub) mismatch.' }, 403);
    }

    const { keyring } = getPortalContext(c);
    const encKey = c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? keyring : undefined;
    const { user: currentUser } = await readActiveSheetUserWithFallback({
      env: c.env,
      kv,
      keyring,
      session: auth.session,
      binding: targetBinding,
      encKey,
      fetchFn,
    });
    if (!currentUser || currentUser.id !== targetBinding.userId) {
      return c.json({ error: 'Vault user record not found.' }, 404);
    }

    c.header('Cache-Control', 'no-store');
    return c.json({
      kdf: currentUser.kdf,
      kdfIterations: currentUser.kdfIterations,
      kdfMemory: currentUser.kdfMemory,
      kdfParallelism: currentUser.kdfParallelism,
      kdfSettings: {
        kdfType: currentUser.kdf,
        iterations: currentUser.kdfIterations,
        memory: currentUser.kdfMemory,
        parallelism: currentUser.kdfParallelism,
      },
    });
  });

  app.post('/portal/api/owner/verify', async (c) => {
    const auth = await requirePortalAuth(c, { verifyCsrf: true });
    if (auth instanceof Response) return auth;
    if (!auth.session.googleSub) {
      return c.json({ error: 'Missing Google account identity (sub) in session.' }, 400);
    }

    const rlRes = await checkPortalRateLimit(c, auth.session.email, 'portal_verify', 10, 15);
    if (rlRes) return rlRes;
    const kv = c.get('kv');
    const ipHash = (await getClientIpHash(c)) ?? 'unknown';

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = PortalVerifyOwnerSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'masterPasswordHash is required.' }, 400);
    }

    const existing = await getUserStorageBinding(kv, auth.session.email);
    if (!existing || !existing.userId) {
      return c.json({ error: 'No registered vault binding found.' }, 400);
    }
    if (existing.googleSub && !constantTimeEqualStrings(existing.googleSub, auth.session.googleSub)) {
      return c.json({ error: 'Google account identity (sub) mismatch.' }, 403);
    }

    const subOwner = await kv.get(`bw:binding:sub:${auth.session.googleSub}`);
    if (subOwner && subOwner.trim().toLowerCase() !== auth.session.email) {
      return c.json(
        { error: 'This Google account is already linked to a different email binding.' },
        403,
      );
    }

    const { keyring } = getPortalContext(c);
    const encKey = c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? keyring : undefined;
    const accessToken = await getPortalAccessToken(c, auth.session);

    return withVaultWriteLock(
      kv,
      {
        email: auth.session.email,
        userId: existing.userId,
        spreadsheetIds: [existing.spreadsheetId],
      },
      async () => {
        if (!(await isPortalSessionStillActive(kv, auth.session))) {
          return c.json({ error: 'Not authenticated' }, 401);
        }
        const freshBinding = await getUserStorageBinding(kv, auth.session.email);
        if (!freshBinding || !freshBinding.userId) {
          return c.json({ error: 'No registered vault binding found.' }, 400);
        }
        if (
          freshBinding.googleSub &&
          (!auth.session.googleSub ||
            !constantTimeEqualStrings(freshBinding.googleSub, auth.session.googleSub))
        ) {
          return c.json({ error: 'Google account identity (sub) mismatch.' }, 403);
        }

        const { user: currentUser, adapter: currentAdapter } =
          await readActiveSheetUserWithFallback({
            env: c.env,
            kv,
            keyring,
            session: auth.session,
            binding: freshBinding,
            encKey,
            fetchFn,
          });
        if (
          !currentUser ||
          currentUser.id !== freshBinding.userId ||
          !(await verifyMasterPasswordServer(
            parsed.data.masterPasswordHash,
            currentUser.masterPasswordSalt,
            currentUser.masterPasswordHash,
          ))
        ) {
          await recordSecurityAudit({
            kv,
            storage: currentAdapter,
            event: 'OWNER_VERIFY_FAILED',
            subjectEmailOrId: auth.session.email,
            deviceId: 'portal',
            ipHash,
            status: 'FAILURE',
          });
          return c.json({ error: 'Invalid Master Password.' }, 403);
        }

        const hasWriteAccess = await canWriteSheetWithToken(
          accessToken,
          freshBinding.spreadsheetId,
          fetchFn,
        );

        await saveUserStorageBinding(kv, {
          ...freshBinding,
          googleSub: auth.session.googleSub,
          ...(hasWriteAccess
            ? {
                oauthClientId: auth.session.oauthClientId,
                encryptedOAuthClientSecret: auth.session.encryptedOAuthClientSecret,
                encryptedRefreshToken: auth.session.encryptedRefreshToken,
              }
            : {}),
          updatedAt: new Date().toISOString(),
        });
        if (hasWriteAccess) {
          await clearAllPortalAccessTokenCaches(kv, auth.session.email);
        }

        await recordSecurityAudit({
          kv,
          storage: currentAdapter,
          event: 'OWNER_SUB_UPGRADED',
          subjectEmailOrId: auth.session.email,
          deviceId: 'portal',
          ipHash,
          status: 'SUCCESS',
          detail: `oauthUpdated:${hasWriteAccess}`,
        });

        return c.json({ ok: true, oauthUpdated: hasWriteAccess });
      },
      options.lockOptions,
    );
  });

  app.post('/portal/api/disconnect', async (c) => {
    const auth = await requirePortalAuth(c, { verifyCsrf: true });
    if (auth instanceof Response) return auth;
    const { sid, session } = auth;

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL).catch((err) => {
      if (err instanceof InvalidJsonPayloadError) return {};
      throw err;
    });
    const parsed = PortalDisconnectSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'Invalid disconnect payload' }, 400);
    }

    const kv = c.get('kv');
    const initialBinding = await getUserStorageBinding(kv, session.email);
    return withVaultWriteLock(
      kv,
      {
        email: session.email,
        userId: initialBinding?.userId,
        spreadsheetIds: initialBinding?.spreadsheetId
          ? [initialBinding.spreadsheetId]
          : [],
      },
      async () => {
        if (!(await isPortalSessionStillActive(kv, session))) {
          return c.json({ error: 'Not authenticated' }, 401);
        }
        const freshBinding = await getUserStorageBinding(kv, session.email);
        const disconnectAccessErr = checkPortalBindingAccess(session, freshBinding);
        if (disconnectAccessErr) {
          return c.json({ error: disconnectAccessErr }, 403);
        }
        if (freshBinding && parsed.data.confirm !== true) {
          return c.json(
            {
              error:
                'Disconnect requires explicit confirmation ({ confirm: true }). Your Google Sheet stays on Drive, but server tokens and active sessions will be wiped.',
            },
            400,
          );
        }

        const { keyring, isHttps, cookieNames } = getPortalContext(c);
        const tokensToRevoke = new Set<string>();
        try {
          tokensToRevoke.add(
            await decryptAtRest(
              keyring,
              session.encryptedRefreshToken,
              oauthRefreshAad(session.email),
              'oauth-rt',
            ),
          );
        } catch {
          // ignore decrypt failure during disconnect cleanup
        }
        if (
          freshBinding?.encryptedRefreshToken &&
          freshBinding.encryptedRefreshToken !== session.encryptedRefreshToken
        ) {
          try {
            tokensToRevoke.add(
              await decryptAtRest(
                keyring,
                freshBinding.encryptedRefreshToken,
                oauthRefreshAad(session.email),
                'oauth-rt',
              ),
            );
          } catch {
            // ignore decrypt failure during disconnect cleanup
          }
        }
        let revocationIncomplete = false;
        for (const rt of tokensToRevoke) {
          const ok = await revokeGoogleToken(rt, fetchFn);
          if (!ok) revocationIncomplete = true;
        }

        const curGen = await getPortalSessionGeneration(kv, session.email);
        await kv.put(portalSessionGenKey(session.email), String(curGen + 1));

        await kv.delete(`bw:binding:email:${session.email}`);
        if (freshBinding?.googleSub) {
          await kv.delete(`bw:binding:sub:${freshBinding.googleSub}`);
        }
        if (freshBinding?.userId) {
          const disc: DisconnectedVaultRecord = {
            email: session.email,
            googleSub: freshBinding.googleSub ?? session.googleSub,
            userId: freshBinding.userId,
            lastSpreadsheetId: freshBinding.spreadsheetId,
            disconnectedAt: new Date().toISOString(),
          };
          await kv.put(disconnectedVaultKey(session.email), JSON.stringify(disc));
          await revokeAllUserSessions(kv, freshBinding.userId, { clearRemembered2fa: true });
          await kv.delete(`bw:binding:uid:${freshBinding.userId}`);
          await kv.delete(`bw:revision_date:${freshBinding.userId}`);
        }
        await clearAllPortalAccessTokenCaches(kv, session.email);
        await deleteRegistrationCode(kv, session.email);
        await kv.delete(`bw:portal:sid:${sid}`);

        await recordSecurityAudit({
          kv,
          event: 'OAUTH_DISCONNECTED',
          subjectEmailOrId: session.email,
          deviceId: 'portal',
          ipHash: (await getClientIpHash(c)) ?? 'unknown',
          status: 'SUCCESS',
          detail: revocationIncomplete ? 'google_revoke_unconfirmed' : undefined,
        });

        appendSetCookie(c, buildCookieHeader(cookieNames.sid, '', 0, isHttps));
        return c.json({
          ok: true,
          ...(revocationIncomplete ? { warning: 'google_revoke_unconfirmed' } : {}),
        });
      },
      options.lockOptions,
    );
  });

  app.post('/portal/api/logout', async (c) => {
    const found = await readPortalSession(c);
    if (found) {
      const providedCsrf = c.req.header('X-Portal-CSRF')?.trim() ?? '';
      if (!providedCsrf || !constantTimeEqualStrings(providedCsrf, found.session.csrfToken)) {
        return c.json({ error: 'Invalid or missing CSRF token' }, 403);
      }
      await c.get('kv').delete(`bw:portal:sid:${found.sid}`);
    }
    const { isHttps, cookieNames } = getPortalContext(c);
    appendSetCookie(c, buildCookieHeader(cookieNames.sid, '', 0, isHttps));
    return c.json({ ok: true });
  });
}
