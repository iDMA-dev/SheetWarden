import { Hono, type Context } from 'hono';
import {
  base32ToBytes,
  constantTimeEqualStrings,
  generateTotpSecret,
  hashRecoveryCode,
  verifyTotpCode,
} from '@hugo-pass/crypto-core';
import {
  consumeRegistrationCodeAtomically,
  deleteRegistrationCode,
  disconnectedVaultKey,
  formatPortalUpstreamError,
  getActiveRegistrationCode,
  getClientIpHash,
  getDisconnectedVault,
  getUserStorageBinding,
  isEmailAllowedForPortal,
  normalizeRegistrationCode,
  registerPortalRoutes,
  resolveEmailByUserId,
  resolveUserOAuthCredentials,
  saveUserStorageBinding,
} from './portal/routes.js';
import {
  pseudonymizeEmail,
  redactSensitiveText,
  recordSecurityAudit,
} from './security/audit.js';
import {
  InvalidJsonPayloadError,
  PayloadTooLargeError,
  enforceBodyLimit,
  readBoundedJson,
  readBoundedText,
} from './security/body-limit.js';
import {
  isBitwardenApiOriginAllowed,
  isPortalOriginAllowed,
  isPortalPath,
} from './security/cors.js';
import {
  decryptAtRest,
  encryptAtRest,
  generateRandomToken,
  generateUuid,
  hashMasterPasswordServer,
  sha256Base64Url,
  sha256Hex,
  verifyMasterPasswordServer,
  type ServerKeyring,
} from './security/crypto.js';
import {
  signAccessJwt,
  signRegisterVerifyJwt,
  verifyAccessJwt,
  verifyRegisterVerifyJwt,
} from './security/jwt.js';
import {
  checkRateLimitBuckets,
  consumeRateLimitBucket,
  recordRateLimitFailureBuckets,
  resetRateLimitBucketsOnSuccess,
  type RateLimitBucketSpec,
} from './security/rate-limit.js';
import {
  SecretConfigError,
  assertValidWorkerSecrets,
  getTrustedServerOrigins,
  resolveTrustedBaseUrl,
} from './security/secrets.js';
import {
  VaultStorageReboundError,
  VaultWriteLockLostError,
  VaultWriteLockTimeoutError,
  type VaultWriteLockOptions,
  type VaultWriteLockTarget,
  type WriteLockLease,
  withVaultWriteLock,
} from './security/locks.js';
import {
  clearRememberedTwoFactor,
  deleteRefreshIndexIfPresent,
  deviceRecordKey,
  parseRefreshTokenIndex,
  refreshTokenIndexKey,
  refreshTokenUsedKey,
  remembered2faKey,
  revokeAllUserSessions,
  revokeDeviceFamilyIfMatching,
  revokeDeviceRecord,
} from './security/sessions.js';
import {
  BODY_LIMITS,
  BulkIdsSchema,
  ChangeKdfSchema,
  ChangePasswordSchema,
  CipherPayloadSchema,
  ConnectTokenFormSchema,
  FolderInputSchema,
  ImportVaultSchema,
  MoveCiphersSchema,
  PreloginSchema,
  RegisterPayloadSchema,
  SendVerificationEmailSchema,
  TwoFactorDisableSchema,
  TwoFactorEnableSchema,
  TwoFactorGetAuthSchema,
  TwoFactorRecoverSchema,
  VerifyPasswordSchema,
  safeIdSchema,
  validateBwKdfParams,
} from './security/validation.js';
import {
  buildAccountKeys,
  buildUserDecryptionOptions,
  serializeCipher,
  serializeFolder,
  serializeProfile,
  serializeSync,
} from './serializers.js';
import { D1KVStore } from './storage/d1-kv.js';
import { SheetCellLimitError, StorageIntegrityError } from './storage/errors.js';
import { GoogleSheetsBitwardenAdapter } from './storage/google-sheets.js';
import type { BitwardenStorageAdapter } from './storage/interface.js';
import type {
  BitwardenWorkerEnv,
  BwCipherRecord,
  BwDeviceRecord,
  BwFolderRecord,
  BwUserRecord,
  KVStore,
  RefreshTokenIndexRecord,
  UserStorageBinding,
} from './types.js';

const ACCESS_TOKEN_TTL_SEC = 3600;
const DEVICE_TTL_SEC = 30 * 24 * 60 * 60;
const MAX_LOGIN_ATTEMPTS = 5;
const RATE_LIMIT_WINDOW_SEC = 15 * 60;
const IMPORT_CHUNK_SIZE = 250;

export interface StorageResolutionContext {
  email?: string;
  userId?: string;
  binding?: UserStorageBinding;
}

export interface CreateBitwardenAppOptions {
  storageFactory?: (
    env: BitwardenWorkerEnv,
    kv: KVStore,
    context: StorageResolutionContext,
  ) => BitwardenStorageAdapter;
  kvFactory?: (env: BitwardenWorkerEnv) => KVStore;
  googleFetchImpl?: typeof fetch;
  lockOptions?: VaultWriteLockOptions;
  importChunkSize?: number;
}

interface AuthVars {
  user: BwUserRecord;
  deviceId: string;
  storage: BitwardenStorageAdapter;
}

export class StorageNotConnectedError extends Error {
  constructor(origin: string) {
    super(
      `Please connect your Google Sheet first at ${origin}/ before creating or logging into your account.`,
    );
    this.name = 'StorageNotConnectedError';
  }
}

function isMaintenanceBlockedWrite(method: string, pathname: string): boolean {
  if (
    method === 'GET' &&
    (pathname === '/portal/auth/google' || pathname === '/portal/auth/google/callback')
  ) {
    return true;
  }
  if (method !== 'POST' && method !== 'PUT' && method !== 'PATCH' && method !== 'DELETE') {
    return false;
  }
  return (
    pathname === '/api/accounts/password' ||
    pathname === '/api/accounts/kdf' ||
    pathname === '/api/accounts/register' ||
    pathname.startsWith('/api/accounts/register/') ||
    pathname === '/identity/accounts/register' ||
    pathname.startsWith('/identity/accounts/register/') ||
    pathname === '/api/two-factor' ||
    pathname.startsWith('/api/two-factor/') ||
    pathname === '/api/ciphers' ||
    pathname.startsWith('/api/ciphers/') ||
    pathname === '/api/folders' ||
    pathname.startsWith('/api/folders/') ||
    pathname === '/portal/auth/google/start' ||
    pathname === '/portal/api/drive/create-vault' ||
    pathname === '/portal/api/drive/select-sheet' ||
    pathname === '/portal/api/disconnect' ||
    pathname === '/portal/api/owner/verify' ||
    pathname === '/portal/api/registration-code'
  );
}

async function assertActiveSheetBinding(
  kv: KVStore,
  userEmail: string,
  storage: BitwardenStorageAdapter,
): Promise<void> {
  if (storage instanceof GoogleSheetsBitwardenAdapter) {
    const latest = await getUserStorageBinding(kv, userEmail);
    if (storage.getAuthMode() === 'oauth-refresh') {
      if (!latest || latest.spreadsheetId !== storage.getSpreadsheetId()) {
        throw new VaultStorageReboundError();
      }
      return;
    }
    if (latest && latest.spreadsheetId !== storage.getSpreadsheetId()) {
      throw new VaultStorageReboundError();
    }
  }
}

function isTransientSheetsError(err: unknown): boolean {
  if (err instanceof StorageIntegrityError || err instanceof SheetCellLimitError) {
    return false;
  }
  if (err instanceof Error) {
    if (err.name === 'AbortError' || err.name === 'TimeoutError') return true;
    if (/Google Sheets API error \((?:429|5\d\d)\)/.test(err.message)) return true;
    if (/Google OAuth refresh failed \(5\d\d\)/.test(err.message)) return true;
    if (/fetch failed|network|ECONNRESET|ETIMEDOUT/i.test(err.message)) return true;
  }
  return false;
}

function bwError(message: string, validationErrors?: Record<string, string[]>) {
  return {
    message,
    validationErrors: validationErrors ?? { '': [message] },
    exceptionMessage: null,
    exceptionStackTrace: null,
    innerExceptionMessage: null,
    object: 'error',
  };
}

function totpAad(userId: string): string {
  return `hugo-bw:totp:v1:${userId}`;
}

function oauthRefreshAad(email: string): string {
  return `hugo-bw:oauth-rt:v1:${email}`;
}

async function getIpHash(c: Context): Promise<string> {
  return (await getClientIpHash(c)) ?? (await sha256Hex('unknown')).slice(0, 16);
}

async function readFlexibleBody(
  c: Context,
  maxBytes = BODY_LIMITS.LOGIN,
): Promise<Record<string, string>> {
  const ct = (c.req.header('Content-Type') ?? '').toLowerCase();
  const rawText = await readBoundedText(c, maxBytes);
  const out: Record<string, string> = {};
  if (!rawText) return out;

  if (ct.includes('application/json')) {
    const parsed = await readBoundedJson(c, maxBytes);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new InvalidJsonPayloadError('Expected JSON object');
    }
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (v !== undefined && v !== null) {
        out[k.toLowerCase()] = String(v);
      }
    }
    return out;
  }

  const params = new URLSearchParams(rawText);
  for (const [k, v] of params.entries()) {
    out[k.toLowerCase()] = v;
  }
  return out;
}

async function deterministicImportUuid(
  userId: string,
  kind: 'folder' | 'cipher',
  payload: string,
): Promise<string> {
  const hex = await sha256Hex(`hugo-bw:import:${kind}:v1:${userId}:${payload}`);
  const timeHi = `4${hex.slice(13, 16)}`;
  const clockSeqVal = ((parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80)
    .toString(16)
    .padStart(2, '0');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${timeHi}-${clockSeqVal}${hex.slice(18, 20)}-${hex.slice(20, 32)}`;
}

function stableCanonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableCanonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableCanonicalJson(obj[k])}`).join(',')}}`;
}

function buildCipherFromPayload(
  userId: string,
  rawBody: Record<string, unknown>,
  existing?: BwCipherRecord,
): BwCipherRecord {
  const data =
    rawBody.cipher && typeof rawBody.cipher === 'object'
      ? (rawBody.cipher as Record<string, unknown>)
      : rawBody;

  const nowIso = new Date().toISOString();
  const typeNum = Number(data.type ?? existing?.type ?? 1);

  return {
    id: existing?.id ?? generateUuid(),
    userId,
    type: Number.isInteger(typeNum) && typeNum >= 1 && typeNum <= 5 ? typeNum : 1,
    folderId:
      data.folderId !== undefined
        ? (data.folderId as string | null)
        : (existing?.folderId ?? null),
    organizationId: null,
    name: (data.name as string | null | undefined) ?? existing?.name ?? null,
    notes: (data.notes as string | null | undefined) ?? existing?.notes ?? null,
    key:
      data.key !== undefined
        ? (data.key as string | null)
        : (existing?.key ?? null),
    fields: (data.fields as unknown[] | null | undefined) ?? existing?.fields ?? null,
    login:
      typeNum === 1
        ? ((data.login as Record<string, unknown> | null | undefined) ??
          existing?.login ??
          null)
        : null,
    secureNote:
      typeNum === 2
        ? ((data.secureNote as Record<string, unknown> | null | undefined) ??
          existing?.secureNote ??
          null)
        : null,
    card:
      typeNum === 3
        ? ((data.card as Record<string, unknown> | null | undefined) ??
          existing?.card ??
          null)
        : null,
    identity:
      typeNum === 4
        ? ((data.identity as Record<string, unknown> | null | undefined) ??
          existing?.identity ??
          null)
        : null,
    sshKey:
      typeNum === 5
        ? ((data.sshKey as Record<string, unknown> | null | undefined) ??
          existing?.sshKey ??
          null)
        : null,
    favorite: Boolean(data.favorite ?? existing?.favorite ?? false),
    reprompt: Number(data.reprompt ?? existing?.reprompt ?? 0),
    passwordHistory:
      (data.passwordHistory as unknown[] | null | undefined) ??
      existing?.passwordHistory ??
      null,
    creationDate: existing?.creationDate ?? nowIso,
    revisionDate: nowIso,
    deletedDate: existing?.deletedDate ?? null,
  };
}

async function makeAuthBuckets(
  action: string,
  ipHash: string,
  email: string,
  opts: { ipMax: number; acctMax: number; ipAcctMax: number; windowSec?: number },
): Promise<RateLimitBucketSpec[]> {
  const windowSeconds = opts.windowSec ?? RATE_LIMIT_WINDOW_SEC;
  const emailHash = (await sha256Hex(email.trim().toLowerCase())).slice(0, 16);
  return [
    {
      key: `bw:rl:${action}:ip:${ipHash}`,
      maxAttempts: opts.ipMax,
      windowSeconds,
      resetOnSuccess: false,
    },
    {
      key: `bw:rl:${action}:acct:${emailHash}`,
      maxAttempts: opts.acctMax,
      windowSeconds,
      resetOnSuccess: false,
    },
    {
      key: `bw:rl:${action}:ip_acct:${ipHash}:${emailHash}`,
      maxAttempts: opts.ipAcctMax,
      windowSeconds,
      resetOnSuccess: true,
    },
  ];
}

export function createBitwardenApp(options: CreateBitwardenAppOptions = {}) {
  const app = new Hono<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>();

  app.onError((err, c) => {
    let pathname = '';
    try {
      pathname = new URL(c.req.url).pathname;
    } catch {
      pathname = c.req.path;
    }
    const safeMsg = redactSensitiveText(
      err instanceof Error ? err.message : String(err),
    );
    console.error('[sheetwarden error]', c.req.method, pathname, safeMsg);

    if (err instanceof PayloadTooLargeError) {
      return pathname.startsWith('/portal/')
        ? c.json({ error: err.message }, 413)
        : c.json(bwError(err.message), 413);
    }
    if (err instanceof InvalidJsonPayloadError) {
      return pathname.startsWith('/portal/')
        ? c.json({ error: err.message }, 400)
        : c.json(bwError(err.message), 400);
    }
    if (err instanceof SheetCellLimitError) {
      return pathname.startsWith('/portal/')
        ? c.json({ error: err.message }, 413)
        : c.json(bwError(err.message), 413);
    }
    if (err instanceof StorageIntegrityError) {
      return pathname.startsWith('/portal/')
        ? c.json({ error: 'Storage integrity verification failed' }, 500)
        : c.json(bwError('Storage integrity verification failed'), 500);
    }
    if (err instanceof SecretConfigError) {
      return pathname.startsWith('/portal/')
        ? c.json({ error: 'Server security configuration error' }, 500)
        : c.json(bwError('Server security configuration error'), 500);
    }
    if (err instanceof VaultWriteLockTimeoutError || err instanceof VaultWriteLockLostError) {
      c.header('Retry-After', '1');
      return pathname.startsWith('/portal/')
        ? c.json({ error: err.message }, 503)
        : c.json(bwError(err.message), 503);
    }
    if (err instanceof VaultStorageReboundError) {
      return pathname.startsWith('/portal/')
        ? c.json({ error: err.message }, 409)
        : c.json(bwError(err.message), 409);
    }
    if (
      err instanceof Error &&
      /Google Sheets API error \(429\)/.test(err.message)
    ) {
      c.header('Retry-After', '5');
      const msg = 'Google Sheets rate limit exceeded; please retry shortly.';
      return pathname.startsWith('/portal/')
        ? c.json({ error: msg }, 429)
        : c.json(bwError(msg), 429);
    }
    if (pathname.startsWith('/portal/')) {
      const formatted = formatPortalUpstreamError(err);
      return c.json({ error: formatted.message }, formatted.status);
    }
    if (err instanceof StorageNotConnectedError) {
      return c.json(bwError(err.message), 400);
    }
    return c.json(bwError('Internal server error'), 500);
  });

  // 1. Validate critical secrets & trusted origin on every request (fail closed)
  app.use('*', async (c, next) => {
    const { keyring } = assertValidWorkerSecrets(c.env);
    const trustedBaseUrl = resolveTrustedBaseUrl(c, c.env);
    c.set('keyring', keyring);
    c.set('trustedBaseUrl', trustedBaseUrl);
    await next();
  });

  // 2. Strict CORS & Security Headers
  app.use('*', async (c, next) => {
    const pathname = new URL(c.req.url).pathname;
    const portalRoute = isPortalPath(pathname);
    const originHeader = c.req.header('Origin');
    const trustedBaseUrl = c.get('trustedBaseUrl');

    if (c.req.method === 'OPTIONS') {
      c.header('Vary', 'Origin');
      if (!originHeader) {
        return c.body(null, 403);
      }
      const allowed = portalRoute
        ? isPortalOriginAllowed(c, c.env, originHeader)
        : isBitwardenApiOriginAllowed(c, c.env, originHeader);
      if (!allowed) {
        return c.body(null, 403);
      }
      c.header('Access-Control-Allow-Origin', originHeader);
      c.header('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,PATCH,OPTIONS');
      c.header(
        'Access-Control-Allow-Headers',
        portalRoute
          ? 'Content-Type,Accept,X-Portal-CSRF'
          : 'Authorization,Content-Type,Accept,Device-Type,Device-Identifier,Bitwarden-Client-Name,Bitwarden-Client-Version,Auth-Email,X-Request-Email,Pragma,Cache-Control',
      );
      if (portalRoute) {
        c.header('Access-Control-Allow-Credentials', 'true');
      }
      c.header('Access-Control-Max-Age', '86400');
      return c.body(null, 204);
    }

    await next();

    c.header('Vary', 'Origin');
    if (originHeader) {
      const allowed = portalRoute
        ? isPortalOriginAllowed(c, c.env, originHeader)
        : isBitwardenApiOriginAllowed(c, c.env, originHeader);
      if (allowed) {
        c.header('Access-Control-Allow-Origin', originHeader);
        if (portalRoute) {
          c.header('Access-Control-Allow-Credentials', 'true');
        }
      }
    }

    if (trustedBaseUrl.startsWith('https://')) {
      c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
    }
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
    if (!c.res.headers.has('Content-Security-Policy')) {
      c.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    }
    if (!pathname.startsWith('/portal/assets/')) {
      c.header('Cache-Control', 'no-store');
    }
  });

  // 3. State store resolution
  app.use('*', async (c, next) => {
    let kv: KVStore | undefined;
    if (options.kvFactory) {
      kv = options.kvFactory(c.env);
    } else if (c.env.BW_DB) {
      kv = new D1KVStore(c.env.BW_DB);
    } else if (c.env.BW_KV) {
      kv = c.env.BW_KV;
    }
    if (!kv) {
      throw new Error(
        'Missing state binding: configure BW_DB (Cloudflare D1) or BW_KV (KV)',
      );
    }
    c.set('kv', kv);
    await next();
  });

  // 3b. Read-only maintenance window guard (allows sync/login/prelogin; blocks mutations with 503)
  app.use('*', async (c, next) => {
    if (c.env.MAINTENANCE_READ_ONLY === 'true') {
      const pathname = new URL(c.req.url).pathname;
      if (isMaintenanceBlockedWrite(c.req.method.toUpperCase(), pathname)) {
        const msg =
          'Vault is temporarily in read-only maintenance mode for key rotation. Please retry shortly.';
        c.header('Retry-After', '60');
        return pathname.startsWith('/portal/')
          ? c.json({ error: msg }, 503)
          : c.json(bwError(msg), 503);
      }
    }
    await next();
  });

  // 4. Register Web Portal UI & Google OAuth/Drive Routes
  registerPortalRoutes(app, {
    fetchImpl: options.googleFetchImpl,
    lockOptions: options.lockOptions,
  });

  function withLockedStorage<T>(
    kv: KVStore,
    target: Exclude<VaultWriteLockTarget, string>,
    storage: BitwardenStorageAdapter,
    fn: (guardedStorage: BitwardenStorageAdapter, lease: WriteLockLease) => Promise<T>,
  ): Promise<T> {
    return withVaultWriteLock(
      kv,
      { ...target, storage },
      async (lease) => {
        const guardedStorage =
          storage instanceof GoogleSheetsBitwardenAdapter
            ? storage.withWriteGuard(() => lease.assertHeld())
            : storage;
        return fn(guardedStorage, lease);
      },
      options.lockOptions,
    );
  }

  async function resolveStorage(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: {
        kv: KVStore;
        auth: AuthVars;
        keyring: ServerKeyring;
        trustedBaseUrl: string;
      };
    }>,
    ctx: { email?: string; userId?: string },
  ): Promise<{ storage: BitwardenStorageAdapter; binding: UserStorageBinding | null }> {
    const kv = c.get('kv');
    const keyring = c.get('keyring');
    let email = ctx.email?.trim().toLowerCase();
    if (!email && ctx.userId) {
      email = (await resolveEmailByUserId(kv, ctx.userId)) ?? undefined;
    }

    const binding = email ? await getUserStorageBinding(kv, email) : null;

    if (options.storageFactory) {
      return {
        storage: options.storageFactory(c.env, kv, {
          email,
          userId: ctx.userId,
          binding: binding ?? undefined,
        }),
        binding,
      };
    }

    const encryptSheet = c.env.ENCRYPT_SHEET_AT_REST !== 'false';
    const encKey = encryptSheet ? keyring : undefined;
    const allowPlaintextDev = !encryptSheet && c.env.ALLOW_UNENCRYPTED_SHEET_IN_DEV === 'true';

    if (binding?.provider === 'google-oauth' && binding.encryptedRefreshToken) {
      const [refreshToken, oauth] = await Promise.all([
        decryptAtRest(
          keyring,
          binding.encryptedRefreshToken,
          oauthRefreshAad(binding.email),
          'oauth-rt',
        ),
        resolveUserOAuthCredentials(c.env, binding, keyring),
      ]);
      const storage = new GoogleSheetsBitwardenAdapter({
        authMode: 'oauth-refresh',
        oauthClientId: oauth.clientId,
        oauthClientSecret: oauth.clientSecret,
        refreshToken,
        userEmail: binding.email,
        spreadsheetId: binding.spreadsheetId,
        kv,
        serverEncKey: encKey,
        allowPlaintextDev,
        fetchImpl: options.googleFetchImpl,
      });
      return { storage, binding };
    }

    if (!binding && email) {
      const disconnected = await getDisconnectedVault(kv, email);
      if (disconnected?.userId) {
        throw new StorageNotConnectedError(c.get('trustedBaseUrl'));
      }
    }

    if (
      c.env.STORAGE_MODE === 'google-sheets' &&
      c.env.GOOGLE_SERVICE_ACCOUNT_EMAIL &&
      c.env.GOOGLE_PRIVATE_KEY &&
      c.env.GOOGLE_SPREADSHEET_ID
    ) {
      const storage = new GoogleSheetsBitwardenAdapter({
        authMode: 'service-account',
        serviceAccountEmail: c.env.GOOGLE_SERVICE_ACCOUNT_EMAIL,
        privateKeyPem: c.env.GOOGLE_PRIVATE_KEY,
        spreadsheetId: c.env.GOOGLE_SPREADSHEET_ID,
        kv,
        serverEncKey: encKey,
        allowPlaintextDev,
        fetchImpl: options.googleFetchImpl,
      });
      return { storage, binding: null };
    }

    throw new StorageNotConnectedError(c.get('trustedBaseUrl'));
  }

  function expectedIdentityIssuers(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: {
        kv: KVStore;
        auth: AuthVars;
        keyring: ServerKeyring;
        trustedBaseUrl: string;
      };
    }>,
  ): string[] {
    const origins = Array.from(getTrustedServerOrigins(c, c.env));
    if (origins.length === 0) {
      origins.push(c.get('trustedBaseUrl'));
    }
    return origins.map((o) => `${o}/identity`);
  }

  async function requireAuth(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: {
        kv: KVStore;
        auth: AuthVars;
        keyring: ServerKeyring;
        trustedBaseUrl: string;
      };
    }>,
    next: () => Promise<void>,
  ) {
    const header = c.req.header('Authorization');
    if (!header?.startsWith('Bearer ')) {
      return c.json(bwError('Unauthorized'), 401);
    }
    const token = header.slice('Bearer '.length).trim();
    const claims = await verifyAccessJwt(
      token,
      c.env.JWT_SECRET,
      expectedIdentityIssuers(c),
    );
    if (!claims) {
      return c.json(bwError('Invalid or expired access token'), 401);
    }

    const kv = c.get('kv');
    let storage: BitwardenStorageAdapter;
    try {
      const resolved = await resolveStorage(c, {
        userId: claims.sub,
        email: claims.email,
      });
      storage = resolved.storage;
    } catch (err) {
      if (err instanceof StorageNotConnectedError) {
        return c.json(bwError(err.message), 401);
      }
      throw err;
    }

    const user = await storage.getUserById(claims.sub);
    if (!user || user.securityStamp !== claims.sstamp) {
      return c.json(bwError('Session invalidated'), 401);
    }

    const rawDevice = await kv.get(deviceRecordKey(user.id, claims.device));
    if (!rawDevice) {
      return c.json(bwError('Device session expired'), 401);
    }
    const device = JSON.parse(rawDevice) as BwDeviceRecord;
    const userGen = user.authGeneration ?? 1;
    if (
      device.revoked ||
      device.userId !== user.id ||
      device.securityStamp !== user.securityStamp ||
      device.authGeneration !== userGen ||
      Date.now() >= device.expiresAt
    ) {
      return c.json(bwError('Device session revoked or expired'), 401);
    }

    c.set('auth', { user, deviceId: claims.device, storage });
    await next();
  }

  async function bumpUserRevision(
    kv: KVStore,
    userId: string,
  ): Promise<number> {
    const key = `bw:revision_date:${userId}`;
    for (let attempt = 0; attempt < 5; attempt++) {
      const raw = await kv.get(key);
      const prev = raw ? Number(raw) || 0 : 0;
      const next = Math.max(Date.now(), prev + 1);
      const nextStr = String(next);
      if (raw === null) {
        if (await kv.putIfAbsent(key, nextStr)) {
          return next;
        }
      } else if (await kv.compareAndSwap(key, raw, nextStr)) {
        return next;
      }
    }
    const latest = await kv.get(key);
    const fallback = Math.max(Date.now(), (latest ? Number(latest) || 0 : 0) + 1);
    await kv.put(key, String(fallback));
    return fallback;
  }

  // Health & Config endpoints
  app.get('/health', (c) =>
    c.json({
      ok: true,
      service: 'sheetwarden',
      maintenanceReadOnly: c.env.MAINTENANCE_READ_ONLY === 'true',
    }),
  );
  app.get('/alive', (c) => c.json(new Date().toISOString()));
  app.get('/api/alive', (c) => c.json(new Date().toISOString()));
  app.get('/api/now', (c) => c.json(new Date().toISOString()));

  app.get('/api/config', (c) => {
    const origin = c.get('trustedBaseUrl');
    return c.json({
      version: '2026.6.0',
      gitHash: 'sheetwarden',
      server: {
        name: 'SheetWarden',
        url: 'https://github.com/iDMA-Dev/SheetWarden',
      },
      settings: {
        disableUserRegistration: false,
        suppressOnboardingInterstitials: false,
      },
      environment: {
        vault: origin,
        api: `${origin}/api`,
        identity: `${origin}/identity`,
        notifications: `${origin}/notifications`,
        sso: `${origin}/sso`,
      },
      push: {
        pushTechnology: 0,
        vapidPublicKey: null,
      },
      featureStates: {},
      object: 'config',
    });
  });

  // Prelogin
  const makePrelogin = (
    kdf: number,
    kdfIterations: number,
    kdfMemory: number | null,
    kdfParallelism: number | null,
  ) => ({
    kdf,
    kdfIterations,
    kdfMemory,
    kdfParallelism,
    kdfSettings: {
      kdfType: kdf,
      iterations: kdfIterations,
      memory: kdfMemory,
      parallelism: kdfParallelism,
    },
    salt: null,
  });

  async function handlePrelogin(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const kv = c.get('kv');
    const ipHash = await getIpHash(c);
    const rl = await consumeRateLimitBucket(kv, `bw:rl:prelogin:${ipHash}`, 60, RATE_LIMIT_WINDOW_SEC);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json(bwError('Too many prelogin requests. Try again later.'), 429);
    }

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = PreloginSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(bwError('Invalid prelogin payload'), 400);
    }
    const email = (parsed.data.email ?? '').trim().toLowerCase();
    try {
      const { storage } = await resolveStorage(c, { email });
      const user = await storage.getUserByEmail(email);
      if (user) {
        return c.json(
          makePrelogin(
            user.kdf,
            user.kdfIterations,
            user.kdfMemory,
            user.kdfParallelism,
          ),
        );
      }
    } catch {
      // Unconnected users receive default prelogin params without leaking existence
    }
    return c.json(makePrelogin(0, 600000, null, null));
  }

  app.post('/identity/accounts/prelogin', enforceBodyLimit(BODY_LIMITS.AUTH_SMALL), handlePrelogin);
  app.post('/api/accounts/prelogin', enforceBodyLimit(BODY_LIMITS.AUTH_SMALL), handlePrelogin);
  app.post(
    '/identity/accounts/prelogin/password',
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    handlePrelogin,
  );
  app.post(
    '/api/accounts/prelogin/password',
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    handlePrelogin,
  );
  app.get('/api/devices/knowndevice', (c) => c.json(true));
  app.get('/devices/knowndevice', (c) => c.json(true));

  // Registration (Multi-User BYO Google Sheet)
  app.post(
    '/identity/accounts/register/send-verification-email',
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const kv = c.get('kv');
      const ipHash = await getIpHash(c);
      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = SendVerificationEmailSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Valid email is required'), 400);
      }

      const email = parsed.data.email.trim().toLowerCase();
      const verifyRl = await consumeRateLimitBucket(
        kv,
        `bw:rl:reg_verify:${ipHash}`,
        20,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!verifyRl.allowed) {
        c.header('Retry-After', String(verifyRl.retryAfterSeconds));
        return c.json(bwError('Too many verification requests. Try again later.'), 429);
      }

      const regName =
        typeof parsed.data.name === 'string' && parsed.data.name.trim()
          ? parsed.data.name.trim().slice(0, 100)
          : null;
      if (!isEmailAllowedForPortal(email, c.env)) {
        return c.json(bwError('Email is not allowed to register on this server.'), 403);
      }

      let storage: BitwardenStorageAdapter;
      let binding: UserStorageBinding | null;
      try {
        const resolved = await resolveStorage(c, { email });
        storage = resolved.storage;
        binding = resolved.binding;
      } catch (err) {
        if (err instanceof StorageNotConnectedError) {
          return c.json(bwError(err.message), 400);
        }
        throw err;
      }

      await storage.ensureSchema();
      if (await storage.getUserByEmail(email)) {
        return c.json(bwError('Email is already registered.'), 400);
      }

      if (binding) {
        const activeCode = await getActiveRegistrationCode(
          kv,
          c.get('keyring'),
          email,
        );
        if (!activeCode) {
          return c.json(
            bwError(
              `Registration is currently locked or expired. Open ${c.get('trustedBaseUrl')}/ and click "Open Registration (5 min)" first.`,
            ),
            400,
          );
        }
      }

      const token = await signRegisterVerifyJwt(
        email,
        c.env.JWT_SECRET,
        `${c.get('trustedBaseUrl')}/identity`,
        900,
        Math.floor(Date.now() / 1000),
        regName,
      );
      return c.json(token);
    },
  );

  async function registerUser(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: {
        kv: KVStore;
        auth: AuthVars;
        keyring: ServerKeyring;
        trustedBaseUrl: string;
      };
    }>,
    requireVerifyToken: boolean,
  ) {
    const rawBody = await readBoundedJson(c, BODY_LIMITS.REGISTER);
    const parsed = RegisterPayloadSchema.safeParse(rawBody);
    if (!parsed.success) {
      console.warn('[sheetwarden register 400]', 'schema_validation_failed');
      return c.json(
        bwError(parsed.error.issues[0]?.message ?? 'Invalid registration payload'),
        400,
      );
    }

    const body = parsed.data;
    const email = body.email.trim().toLowerCase();
    const mpAuth =
      body.masterPasswordAuthentication ??
      body.MasterPasswordAuthentication ??
      body.masterPasswordAuthenticationData;
    const mpUnlock =
      body.masterPasswordUnlock ??
      body.MasterPasswordUnlock ??
      body.masterPasswordUnlockData;

    const masterPasswordHash = String(
      body.masterPasswordHash ??
        mpAuth?.masterPasswordAuthenticationHash ??
        mpAuth?.MasterPasswordAuthenticationHash ??
        mpAuth?.hash ??
        mpAuth?.masterPasswordHash ??
        '',
    );
    const key = String(
      body.userSymmetricKey ??
        body.key ??
        mpUnlock?.masterKeyWrappedUserKey ??
        mpUnlock?.masterKeyEncryptedUserKey ??
        mpUnlock?.key ??
        '',
    );
    const keyId =
      typeof mpUnlock?.containedKeyId === 'string' && mpUnlock.containedKeyId
        ? mpUnlock.containedKeyId
        : null;

    const kdfObj = mpAuth?.kdf ?? mpAuth?.Kdf ?? mpUnlock?.kdf ?? mpUnlock?.Kdf ?? body;
    const parsedKdf = Number(
      (kdfObj as { kdfType?: number; kdf?: number }).kdfType ??
        (kdfObj as { kdf?: number }).kdf ??
        body.kdf ??
        0,
    );
    const parsedKdfIterations = Number(
      (kdfObj as { iterations?: number; kdfIterations?: number }).iterations ??
        (kdfObj as { kdfIterations?: number }).kdfIterations ??
        body.kdfIterations ??
        600000,
    );
    const rawKdfMemory =
      (kdfObj as { memory?: number | null; kdfMemory?: number | null }).memory ??
      (kdfObj as { kdfMemory?: number | null }).kdfMemory ??
      body.kdfMemory;
    const rawKdfParallelism =
      (kdfObj as { parallelism?: number | null; kdfParallelism?: number | null })
        .parallelism ??
      (kdfObj as { kdfParallelism?: number | null }).kdfParallelism ??
      body.kdfParallelism;

    const parsedKdfMemory =
      rawKdfMemory !== undefined && rawKdfMemory !== null ? Number(rawKdfMemory) : null;
    const parsedKdfParallelism =
      rawKdfParallelism !== undefined && rawKdfParallelism !== null
        ? Number(rawKdfParallelism)
        : null;

    const kdfCheck = validateBwKdfParams({
      kdf: parsedKdf,
      kdfIterations: parsedKdfIterations,
      kdfMemory: parsedKdfMemory,
      kdfParallelism: parsedKdfParallelism,
    });
    if (!kdfCheck.ok) {
      return c.json(bwError(kdfCheck.error), 400);
    }

    let hint = body.masterPasswordHint ? String(body.masterPasswordHint) : null;
    const accountKeysRaw = body.accountKeys ?? body.AccountKeys;
    const legacyKeys = body.userAsymmetricKeys ?? body.keys;
    const pkePair =
      accountKeysRaw?.publicKeyEncryptionKeyPair ??
      accountKeysRaw?.PublicKeyEncryptionKeyPair;
    const sigPairRaw =
      accountKeysRaw?.signatureKeyPair ?? accountKeysRaw?.SignatureKeyPair;
    const secStateRaw =
      accountKeysRaw?.securityState ?? accountKeysRaw?.SecurityState;

    const publicKey =
      pkePair?.publicKey ??
      accountKeysRaw?.accountPublicKey ??
      legacyKeys?.publicKey ??
      null;
    const privateKey =
      pkePair?.wrappedPrivateKey ??
      accountKeysRaw?.userKeyEncryptedAccountPrivateKey ??
      legacyKeys?.encryptedPrivateKey ??
      null;
    const signedPublicKey = pkePair?.signedPublicKey ?? null;
    const signatureKeyPair =
      sigPairRaw?.wrappedSigningKey && sigPairRaw?.verifyingKey
        ? {
            ...(sigPairRaw.signatureAlgorithm
              ? { signatureAlgorithm: sigPairRaw.signatureAlgorithm }
              : {}),
            wrappedSigningKey: sigPairRaw.wrappedSigningKey,
            verifyingKey: sigPairRaw.verifyingKey,
          }
        : null;
    const securityState =
      typeof secStateRaw?.securityState === 'string' &&
      typeof secStateRaw?.securityVersion === 'number'
        ? {
            securityState: secStateRaw.securityState,
            securityVersion: secStateRaw.securityVersion,
          }
        : null;

    if (!email || !masterPasswordHash || !key) {
      console.warn('[sheetwarden register 400]', 'missing_required_fields');
      return c.json(bwError('Missing required registration fields'), 400);
    }

    const kv = c.get('kv');
    let verifiedName: string | null = null;
    let verifyJti: string | null = null;
    if (requireVerifyToken) {
      const verifyToken = String(body.emailVerificationToken ?? '')
        .trim()
        .replace(/^"|"$/g, '');
      const verified = await verifyRegisterVerifyJwt(
        verifyToken,
        c.env.JWT_SECRET,
        expectedIdentityIssuers(c),
      );
      if (!verified || verified.email !== email) {
        console.warn('[sheetwarden register 400]', 'invalid_verify_token');
        return c.json(bwError('Invalid or expired email verification token'), 400);
      }
      if (await kv.get(`bw:reg_verify:used:${verified.jti}`)) {
        return c.json(bwError('Email verification token has already been used'), 400);
      }
      verifyJti = verified.jti;
      verifiedName = verified.name ?? null;
    }

    let name = body.name ? String(body.name) : verifiedName;

    if (!isEmailAllowedForPortal(email, c.env)) {
      return c.json(bwError('Email is not allowed to register on this server.'), 403);
    }

    let storage: BitwardenStorageAdapter;
    let binding: UserStorageBinding | null;
    try {
      const resolved = await resolveStorage(c, { email });
      storage = resolved.storage;
      binding = resolved.binding;
    } catch (err) {
      if (err instanceof StorageNotConnectedError) {
        console.warn('[sheetwarden register 400]', 'storage_not_connected');
        return c.json(bwError(err.message), 400);
      }
      throw err;
    }

    return withLockedStorage(
      kv,
      { email, extraKeys: [`bw:lock:register:${email}`] },
      storage,
      async (storage) => {
        const [freshBinding, disconnectedRec] = await Promise.all([
          getUserStorageBinding(kv, email),
          getDisconnectedVault(kv, email),
        ]);
        if (disconnectedRec?.userId) {
          return c.json(
            bwError(
              `This vault was disconnected and requires owner verification on ${c.get('trustedBaseUrl')}/ before rebinding.`,
            ),
            409,
          );
        }
        if (binding) {
          if (!freshBinding || freshBinding.spreadsheetId !== binding.spreadsheetId) {
            throw new VaultStorageReboundError();
          }
        } else if (freshBinding) {
          throw new VaultStorageReboundError();
        }
        const activeBinding = freshBinding;

        await storage.ensureSchema();
        if (await storage.getUserByEmail(email)) {
          console.warn('[sheetwarden register 400]', 'already_registered');
          return c.json(bwError('Email is already registered.'), 400);
        }

        const ipHash = await getIpHash(c);
        if (activeBinding) {
          const regBuckets = await makeAuthBuckets('reg', ipHash, email, {
            ipMax: 15,
            acctMax: 15,
            ipAcctMax: MAX_LOGIN_ATTEMPTS,
          });
          const rl = await checkRateLimitBuckets(kv, regBuckets);
          if (!rl.allowed) {
            c.header('Retry-After', String(rl.retryAfterSeconds));
            return c.json(
              bwError('Too many invalid registration code attempts. Try again later.'),
              429,
            );
          }

          const activeCode = await getActiveRegistrationCode(
            kv,
            c.get('keyring'),
            email,
          );
          if (!activeCode) {
            console.warn('[sheetwarden register 400]', 'reg_window_expired');
            return c.json(
              bwError(
                `Registration is currently locked or expired. Open ${c.get('trustedBaseUrl')}/ and click "Open Registration (5 min)" first.`,
              ),
              400,
            );
          }

          const allowSameIp = c.env.ALLOW_SAME_IP_REGISTRATION === 'true';
          const reqIpHash = await getClientIpHash(c);
          const matchedSameIp = Boolean(
            allowSameIp &&
              activeCode.ipHash &&
              reqIpHash &&
              constantTimeEqualStrings(activeCode.ipHash, reqIpHash),
          );
          const hintNorm = hint ? normalizeRegistrationCode(hint) : '';
          const nameNorm = name ? normalizeRegistrationCode(name) : '';
          const hintHash = hintNorm ? await sha256Hex(hintNorm) : '';
          const nameHash = nameNorm ? await sha256Hex(nameNorm) : '';
          const matchedHint = Boolean(
            hintHash && constantTimeEqualStrings(hintHash, activeCode.codeHash),
          );
          const matchedName = Boolean(
            !matchedHint &&
              nameHash &&
              constantTimeEqualStrings(nameHash, activeCode.codeHash),
          );

          if (!matchedSameIp && !matchedHint && !matchedName) {
            await recordRateLimitFailureBuckets(kv, regBuckets);
            await recordSecurityAudit({
              kv,
              storage,
              event: 'REGISTER_CODE_FAIL',
              subjectEmailOrId: email,
              deviceId: 'setup',
              ipHash,
              status: 'FAILURE',
            });
            console.warn('[sheetwarden register 400]', 'reg_network_or_code_mismatch');
            return c.json(
              bwError(
                `Registration requires the 8-character code from ${c.get('trustedBaseUrl')}/. Copy the code from the Portal and paste it into the "Name" field when creating your account.`,
              ),
              400,
            );
          }

          // Atomic single-use consumption prevents concurrent registration races
          const consumed = await consumeRegistrationCodeAtomically(
            kv,
            email,
            activeCode.rawRecord,
          );
          if (!consumed) {
            return c.json(
              bwError('Registration window or code has already been consumed.'),
              400,
            );
          }

          await resetRateLimitBucketsOnSuccess(kv, regBuckets);
          if (matchedHint) {
            hint = null;
          }
          if (matchedName) {
            name = null;
          }
        }

        if (verifyJti) {
          const claimedJti = await kv.putIfAbsent(`bw:reg_verify:used:${verifyJti}`, '1', {
            expirationTtl: 1800,
          });
          if (!claimedJti) {
            return c.json(bwError('Email verification token has already been used'), 400);
          }
        }

        const salt = generateRandomToken(16);
        const serverHash = await hashMasterPasswordServer(masterPasswordHash, salt);
        const nowMs = Date.now();
        const nowIso = new Date(nowMs).toISOString();

        const user: BwUserRecord = {
          id: generateUuid(),
          email,
          name,
          masterPasswordSalt: salt,
          masterPasswordHash: serverHash,
          masterPasswordHint: hint,
          key,
          keyId,
          publicKey,
          privateKey,
          signedPublicKey,
          signatureKeyPair,
          securityState,
          kdf: parsedKdf,
          kdfIterations: parsedKdfIterations,
          kdfMemory: parsedKdfMemory,
          kdfParallelism: parsedKdfParallelism,
          securityStamp: generateUuid(),
          authGeneration: 1,
          revisionDate: nowMs,
          twoFactorEnabled: false,
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        await storage.saveUser(user);
        await kv.put(`bw:revision_date:${user.id}`, String(nowMs));
        if (activeBinding) {
          await saveUserStorageBinding(kv, {
            ...activeBinding,
            userId: user.id,
            updatedAt: nowIso,
          });
        } else {
          await kv.put(`bw:binding:uid:${user.id}`, email);
        }
        await kv.delete(disconnectedVaultKey(email));

        await recordSecurityAudit({
          kv,
          storage,
          event: 'USER_REGISTERED',
          subjectEmailOrId: email,
          deviceId: 'setup',
          ipHash,
          status: 'SUCCESS',
        });

        return c.json({
          object: requireVerifyToken ? 'registerFinish' : 'register',
          captchaBypassToken: null,
        });
      },
    );
  }

  app.post(
    '/identity/accounts/register/finish',
    enforceBodyLimit(BODY_LIMITS.REGISTER),
    (c) => registerUser(c, true),
  );
  app.post(
    '/identity/accounts/register',
    enforceBodyLimit(BODY_LIMITS.REGISTER),
    (c) => registerUser(c, false),
  );
  app.post(
    '/api/accounts/register',
    enforceBodyLimit(BODY_LIMITS.REGISTER),
    (c) => registerUser(c, false),
  );

  const handlePasswordHint = (
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: {
        kv: KVStore;
        auth: AuthVars;
        keyring: ServerKeyring;
        trustedBaseUrl: string;
      };
    }>,
  ) =>
    c.json(
      bwError(
        `For your security, password hints are never emailed or shown publicly. Sign in with Google at ${c.get('trustedBaseUrl')}/ to view your saved Master Password Hint.`,
      ),
      400,
    );
  app.post(
    '/api/accounts/password-hint',
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    handlePasswordHint,
  );
  app.post(
    '/identity/accounts/password-hint',
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    handlePasswordHint,
  );

  // OAuth2 Connect Token (Login & Refresh)
  async function handleConnectToken(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const kv = c.get('kv');
    const ipHash = await getIpHash(c);

    let formRaw: Record<string, string>;
    try {
      formRaw = await readFlexibleBody(c, BODY_LIMITS.LOGIN);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return c.json(
          { error: 'invalid_request', error_description: err.message },
          413,
        );
      }
      return c.json({ error: 'invalid_request', error_description: 'Invalid body' }, 400);
    }

    const parsedForm = ConnectTokenFormSchema.safeParse(formRaw);
    if (!parsedForm.success) {
      return c.json(
        {
          error: 'invalid_request',
          error_description: parsedForm.error.issues[0]?.message ?? 'Invalid token request',
        },
        400,
      );
    }
    const form = parsedForm.data;
    const grantType = form.grant_type;
    const deviceIdentifier = form.deviceidentifier || generateUuid();
    const deviceName = (form.devicename || 'Bitwarden Client').slice(0, 100);
    const deviceType = Number(form.devicetype ?? '0') || 0;

    if (grantType === 'refresh_token') {
      const refreshRl = await consumeRateLimitBucket(
        kv,
        `bw:rl:refresh:ip:${ipHash}`,
        60,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!refreshRl.allowed) {
        c.header('Retry-After', String(refreshRl.retryAfterSeconds));
        return c.json(
          { error: 'invalid_grant', error_description: 'Too many refresh requests.' },
          429,
        );
      }

      const incomingRefresh = form.refresh_token ?? '';
      if (!incomingRefresh) {
        return c.json(
          { error: 'invalid_grant', error_description: 'Missing refresh_token' },
          400,
        );
      }

      const incomingHash = await sha256Base64Url(incomingRefresh);
      const rtKey = refreshTokenIndexKey(incomingHash);
      const rawIndex = await kv.get(rtKey);

      if (!rawIndex) {
        // Check if this was a previously rotated refresh token -> REUSE DETECTED!
        const usedMetaRaw = await kv.get(refreshTokenUsedKey(incomingHash));
        if (usedMetaRaw) {
          const usedIdx = parseRefreshTokenIndex(usedMetaRaw);
          if (usedIdx) {
            const dKey = deviceRecordKey(usedIdx.userId, usedIdx.deviceIdentifier);
            const revokedMatchingFamily = await revokeDeviceFamilyIfMatching(
              kv,
              dKey,
              usedIdx.tokenFamilyId,
              DEVICE_TTL_SEC,
            );
            const subjectEmail =
              (await resolveEmailByUserId(kv, usedIdx.userId)) ?? usedIdx.userId;
            await recordSecurityAudit({
              kv,
              event: 'TOKEN_REFRESH_REUSE_DETECTED',
              subjectEmailOrId: subjectEmail,
              deviceId: usedIdx.deviceIdentifier,
              ipHash,
              status: 'ALERT',
              detail: revokedMatchingFamily
                ? `family:${usedIdx.tokenFamilyId}`
                : `stale_family:${usedIdx.tokenFamilyId}`,
            });
          }
        }
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const idx = parseRefreshTokenIndex(rawIndex);
      if (!idx) {
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const nowClaimMs = Date.now();
      if (
        idx.state === 'rotating' &&
        typeof idx.leaseUntil === 'number' &&
        nowClaimMs < idx.leaseUntil
      ) {
        // Another concurrent refresh is currently rotating this token; reject without revoking winner
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const activeIndexObj: RefreshTokenIndexRecord = {
        userId: idx.userId,
        deviceIdentifier: idx.deviceIdentifier,
        tokenFamilyId: idx.tokenFamilyId,
        state: 'active',
      };
      const rotatingRec: RefreshTokenIndexRecord = {
        userId: idx.userId,
        deviceIdentifier: idx.deviceIdentifier,
        tokenFamilyId: idx.tokenFamilyId,
        state: 'rotating',
        rotateNonce: generateRandomToken(16),
        leaseUntil: nowClaimMs + 15_000,
      };
      const rotatingJson = JSON.stringify(rotatingRec);
      const activeJson = JSON.stringify(activeIndexObj);

      const claimed = await kv.compareAndSwap(rtKey, rawIndex, rotatingJson, {
        expirationTtl: DEVICE_TTL_SEC,
      });
      if (!claimed) {
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const rollbackRotatingToActive = async () => {
        await kv.compareAndSwap(rtKey, rotatingJson, activeJson, {
          expirationTtl: DEVICE_TTL_SEC,
        });
      };

      const dKey = deviceRecordKey(idx.userId, idx.deviceIdentifier);
      const rawDevice = await kv.get(dKey);
      if (!rawDevice) {
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        return c.json({ error: 'invalid_grant' }, 400);
      }
      const device = JSON.parse(rawDevice) as BwDeviceRecord;
      if (device.tokenFamilyId !== idx.tokenFamilyId) {
        // A newer login superseded this device's token family; reject stale token without revoking the new session.
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        return c.json({ error: 'invalid_grant' }, 400);
      }
      if (
        device.revoked ||
        Date.now() >= device.expiresAt ||
        device.userId !== idx.userId ||
        !constantTimeEqualStrings(incomingHash, device.refreshTokenHash)
      ) {
        await revokeDeviceFamilyIfMatching(kv, dKey, idx.tokenFamilyId, DEVICE_TTL_SEC);
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        return c.json({ error: 'invalid_grant' }, 400);
      }

      let storage: BitwardenStorageAdapter;
      try {
        storage = (await resolveStorage(c, { userId: device.userId })).storage;
      } catch {
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        return c.json({ error: 'invalid_grant' }, 400);
      }
      let user: BwUserRecord | null;
      try {
        user = await storage.getUserById(device.userId);
      } catch (err) {
        if (isTransientSheetsError(err)) {
          await rollbackRotatingToActive();
          const is429 = err instanceof Error && /429/.test(err.message);
          c.header('Retry-After', is429 ? '5' : '2');
          return c.json(
            {
              error: 'temporarily_unavailable',
              error_description: 'Storage temporarily unavailable; please retry.',
            },
            is429 ? 429 : 503,
          );
        }
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        throw err;
      }
      if (!user) {
        await revokeDeviceRecord(kv, dKey, device, DEVICE_TTL_SEC);
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const currentGeneration = user.authGeneration ?? 1;
      if (
        device.securityStamp !== user.securityStamp ||
        device.authGeneration !== currentGeneration
      ) {
        await revokeDeviceRecord(kv, dKey, device, DEVICE_TTL_SEC);
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        await recordSecurityAudit({
          kv,
          storage: c.env.MAINTENANCE_READ_ONLY === 'true' ? null : storage,
          event: 'SESSION_REVOKED',
          subjectEmailOrId: user.email,
          deviceId: device.deviceIdentifier,
          ipHash,
          status: 'ALERT',
          detail: 'refresh_stamp_or_generation_mismatch',
        });
        return c.json({ error: 'invalid_grant' }, 400);
      }

      // Ensure our rotation lease is still held right before committing device update
      const currentRtRaw = await kv.get(rtKey);
      if (currentRtRaw !== rotatingJson) {
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const nextRefresh = generateRandomToken(32);
      const nextRefreshHash = await sha256Base64Url(nextRefresh);
      const nowMs = Date.now();
      const updatedDevice: BwDeviceRecord = {
        ...device,
        previousRefreshTokenHash: incomingHash,
        refreshTokenHash: nextRefreshHash,
        lastUsedAt: nowMs,
        expiresAt: nowMs + DEVICE_TTL_SEC * 1000,
      };

      const casOk = await kv.compareAndSwap(
        dKey,
        rawDevice,
        JSON.stringify(updatedDevice),
        { expirationTtl: DEVICE_TTL_SEC },
      );
      if (!casOk) {
        await revokeDeviceFamilyIfMatching(
          kv,
          dKey,
          device.tokenFamilyId,
          DEVICE_TTL_SEC,
        );
        await kv.compareAndSwap(rtKey, rotatingJson, null);
        await recordSecurityAudit({
          kv,
          storage: c.env.MAINTENANCE_READ_ONLY === 'true' ? null : storage,
          event: 'TOKEN_REFRESH_REUSE_DETECTED',
          subjectEmailOrId: user.email,
          deviceId: device.deviceIdentifier,
          ipHash,
          status: 'ALERT',
          detail: 'concurrent_refresh_cas_conflict',
        });
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const usedRecord: RefreshTokenIndexRecord = {
        userId: user.id,
        deviceIdentifier: device.deviceIdentifier,
        tokenFamilyId: device.tokenFamilyId,
      };
      // Write `rt_used` and new `rt` BEFORE deleting the rotating `rt` key to close the reuse window
      await Promise.all([
        kv.put(refreshTokenUsedKey(incomingHash), JSON.stringify(usedRecord), {
          expirationTtl: DEVICE_TTL_SEC,
        }),
        kv.put(
          refreshTokenIndexKey(nextRefreshHash),
          JSON.stringify({ ...usedRecord, state: 'active' }),
          { expirationTtl: DEVICE_TTL_SEC },
        ),
      ]);
      await kv.compareAndSwap(rtKey, rotatingJson, null);

      const accessToken = await signAccessJwt(
        {
          issuer: `${c.get('trustedBaseUrl')}/identity`,
          userId: user.id,
          email: user.email,
          name: user.name,
          securityStamp: user.securityStamp,
          deviceIdentifier: device.deviceIdentifier,
        },
        c.env.JWT_SECRET,
        ACCESS_TOKEN_TTL_SEC,
      );

      return c.json({
        access_token: accessToken,
        expires_in: ACCESS_TOKEN_TTL_SEC,
        token_type: 'Bearer',
        refresh_token: nextRefresh,
        Key: user.key,
        PrivateKey: user.privateKey,
        Kdf: user.kdf,
        KdfIterations: user.kdfIterations,
        KdfMemory: user.kdfMemory,
        KdfParallelism: user.kdfParallelism,
        ResetMasterPassword: false,
        ForcePasswordReset: false,
        MasterPasswordPolicy: { Object: 'masterPasswordPolicy' },
        AccountKeys: buildAccountKeys(user),
        UserDecryptionOptions: buildUserDecryptionOptions(user),
        scope: 'api offline_access',
      });
    }

    // Password grant
    const email = (form.username ?? '').trim().toLowerCase();
    if (!email || !email.includes('@')) {
      return c.json(
        { error: 'invalid_grant', error_description: 'Username or password is incorrect.' },
        400,
      );
    }

    const loginEmailHash = (await sha256Hex(email)).slice(0, 16);
    const [ipBurst, acctBurst] = await Promise.all([
      consumeRateLimitBucket(kv, `bw:rl:login_burst:ip:${ipHash}`, 40, RATE_LIMIT_WINDOW_SEC),
      consumeRateLimitBucket(
        kv,
        `bw:rl:login_burst:acct:${loginEmailHash}`,
        30,
        RATE_LIMIT_WINDOW_SEC,
      ),
    ]);
    if (!ipBurst.allowed || !acctBurst.allowed) {
      c.header(
        'Retry-After',
        String(Math.max(ipBurst.retryAfterSeconds, acctBurst.retryAfterSeconds)),
      );
      return c.json(
        {
          error: 'invalid_grant',
          error_description: 'Too many login attempts. Try again later.',
        },
        429,
      );
    }

    const loginBuckets = await makeAuthBuckets('login', ipHash, email, {
      ipMax: 25,
      acctMax: 20,
      ipAcctMax: MAX_LOGIN_ATTEMPTS,
    });
    const rl = await checkRateLimitBuckets(kv, loginBuckets);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json(
        {
          error: 'invalid_grant',
          error_description: 'Too many failed login attempts. Try again later.',
        },
        429,
      );
    }

    const auditStorageForLogin = (s: BitwardenStorageAdapter) =>
      c.env.MAINTENANCE_READ_ONLY === 'true' ? null : s;

    let storage: BitwardenStorageAdapter;
    let binding: UserStorageBinding | null;
    try {
      const resolved = await resolveStorage(c, { email });
      storage = resolved.storage;
      binding = resolved.binding;
    } catch (err) {
      if (err instanceof StorageNotConnectedError) {
        return c.json(
          { error: 'invalid_grant', error_description: err.message },
          400,
        );
      }
      throw err;
    }

    const passwordHash = form.password ?? '';
    const user = await storage.getUserByEmail(email);

    if (
      !user ||
      !(await verifyMasterPasswordServer(
        passwordHash,
        user.masterPasswordSalt,
        user.masterPasswordHash,
      ))
    ) {
      await recordRateLimitFailureBuckets(kv, loginBuckets);
      await recordSecurityAudit({
        kv,
        storage: auditStorageForLogin(storage),
        event: 'LOGIN_PASSWORD_FAIL',
        subjectEmailOrId: email,
        deviceId: deviceIdentifier,
        ipHash,
        status: 'FAILURE',
      });
      return c.json(
        {
          error: 'invalid_grant',
          error_description: 'Username or password is incorrect.',
        },
        400,
      );
    }

    let issuedTwoFactorToken: string | undefined;

    if (user.twoFactorEnabled) {
      const provider = form.twofactorprovider;
      const twoFactorToken = form.twofactortoken;
      const remember = form.twofactorremember === '1' || form.twofactorremember === 'true';

      if (!twoFactorToken || provider === undefined) {
        return c.json(
          {
            TwoFactorProviders: ['0'],
            TwoFactorProviders2: { '0': null },
            MasterPasswordPolicy: { Object: 'masterPasswordPolicy' },
            error: 'invalid_grant',
            error_description: 'Two factor required.',
          },
          400,
        );
      }

      const tfaBuckets = await makeAuthBuckets('2fa', ipHash, email, {
        ipMax: 20,
        acctMax: 15,
        ipAcctMax: MAX_LOGIN_ATTEMPTS,
      });
      const tfaRl = await checkRateLimitBuckets(kv, tfaBuckets);
      if (!tfaRl.allowed) {
        c.header('Retry-After', String(tfaRl.retryAfterSeconds));
        return c.json(
          {
            error: 'invalid_grant',
            error_description: 'Too many failed two-factor attempts. Try again later.',
          },
          429,
        );
      }

      if (provider === '0') {
        if (!user.encryptedTotpSecret) {
          return c.json(
            { error: 'invalid_grant', error_description: '2FA misconfigured' },
            400,
          );
        }
        const secret = await decryptAtRest(
          c.get('keyring'),
          user.encryptedTotpSecret,
          totpAad(user.id),
          'totp',
        );
        const totpCheck = verifyTotpCode(secret, twoFactorToken, { window: 1 });
        if (!totpCheck.valid || totpCheck.matchedCounter === undefined) {
          await recordRateLimitFailureBuckets(kv, tfaBuckets);
          await recordSecurityAudit({
            kv,
            storage: auditStorageForLogin(storage),
            event: 'LOGIN_2FA_FAIL',
            subjectEmailOrId: email,
            deviceId: deviceIdentifier,
            ipHash,
            status: 'FAILURE',
            detail: 'invalid_totp',
          });
          return c.json(
            { error: 'invalid_grant', error_description: 'Invalid two factor token.' },
            400,
          );
        }

        const replayKey = `bw:totp:used:${user.id}:${totpCheck.matchedCounter}`;
        const replayAccepted = await kv.putIfAbsent(replayKey, '1', {
          expirationTtl: 120,
        });
        if (!replayAccepted) {
          await recordRateLimitFailureBuckets(kv, tfaBuckets);
          await recordSecurityAudit({
            kv,
            storage: auditStorageForLogin(storage),
            event: 'LOGIN_2FA_REPLAY',
            subjectEmailOrId: email,
            deviceId: deviceIdentifier,
            ipHash,
            status: 'ALERT',
            detail: 'totp_replay',
          });
          return c.json(
            {
              error: 'invalid_grant',
              error_description: 'Two factor token already used.',
            },
            400,
          );
        }

        await resetRateLimitBucketsOnSuccess(kv, tfaBuckets);

        if (remember) {
          issuedTwoFactorToken = generateRandomToken(32);
          const rememberHash = await sha256Base64Url(issuedTwoFactorToken);
          await kv.put(remembered2faKey(user.id, deviceIdentifier), rememberHash, {
            expirationTtl: DEVICE_TTL_SEC,
          });
        }
      } else if (provider === '5') {
        const expectedHash = await kv.get(remembered2faKey(user.id, deviceIdentifier));
        const incomingHash = await sha256Base64Url(twoFactorToken);
        if (!expectedHash || !constantTimeEqualStrings(incomingHash, expectedHash)) {
          await recordRateLimitFailureBuckets(kv, tfaBuckets);
          return c.json(
            {
              TwoFactorProviders: ['0'],
              TwoFactorProviders2: { '0': null },
              error: 'invalid_grant',
              error_description: 'Two factor required.',
            },
            400,
          );
        }
        await resetRateLimitBucketsOnSuccess(kv, tfaBuckets);
      } else {
        return c.json(
          { error: 'invalid_grant', error_description: 'Unsupported 2FA provider.' },
          400,
        );
      }
    }

    await resetRateLimitBucketsOnSuccess(kv, loginBuckets);

    if (c.env.MAINTENANCE_READ_ONLY !== 'true') {
      if (binding && binding.userId !== user.id) {
        await withVaultWriteLock(
          kv,
          { email, userId: user.id, spreadsheetIds: [binding.spreadsheetId] },
          async () => {
            const freshBinding = await getUserStorageBinding(kv, email);
            if (
              freshBinding &&
              freshBinding.spreadsheetId === binding!.spreadsheetId &&
              !freshBinding.userId
            ) {
              await saveUserStorageBinding(kv, {
                ...freshBinding,
                userId: user.id,
                updatedAt: new Date().toISOString(),
              });
            }
          },
          options.lockOptions,
        );
      } else if (!binding) {
        await kv.put(`bw:binding:uid:${user.id}`, user.email);
      }
    }

    // Remove any previous refresh-token index when re-logging in with same deviceIdentifier
    const dKey = deviceRecordKey(user.id, deviceIdentifier);
    const existingDeviceRaw = await kv.get(dKey);
    if (existingDeviceRaw) {
      try {
        const existingDev = JSON.parse(existingDeviceRaw) as BwDeviceRecord;
        await deleteRefreshIndexIfPresent(kv, existingDev.refreshTokenHash);
        await deleteRefreshIndexIfPresent(kv, existingDev.previousRefreshTokenHash);
      } catch {
        // ignore corrupted old record
      }
    }

    const refreshToken = generateRandomToken(32);
    const refreshTokenHash = await sha256Base64Url(refreshToken);
    const tokenFamilyId = generateUuid();
    const nowMs = Date.now();

    const device: BwDeviceRecord = {
      deviceIdentifier,
      deviceName,
      deviceType,
      userId: user.id,
      securityStamp: user.securityStamp,
      authGeneration: user.authGeneration ?? 1,
      tokenFamilyId,
      refreshTokenHash,
      createdAt: nowMs,
      lastUsedAt: nowMs,
      expiresAt: nowMs + DEVICE_TTL_SEC * 1000,
      revoked: false,
    };

    const indexRec: RefreshTokenIndexRecord = {
      userId: user.id,
      deviceIdentifier,
      tokenFamilyId,
      state: 'active',
    };

    await Promise.all([
      kv.put(dKey, JSON.stringify(device), {
        expirationTtl: DEVICE_TTL_SEC,
      }),
      kv.put(refreshTokenIndexKey(refreshTokenHash), JSON.stringify(indexRec), {
        expirationTtl: DEVICE_TTL_SEC,
      }),
    ]);

    const accessToken = await signAccessJwt(
      {
        issuer: `${c.get('trustedBaseUrl')}/identity`,
        userId: user.id,
        email: user.email,
        name: user.name,
        securityStamp: user.securityStamp,
        deviceIdentifier,
      },
      c.env.JWT_SECRET,
      ACCESS_TOKEN_TTL_SEC,
    );

    await recordSecurityAudit({
      kv,
      storage: auditStorageForLogin(storage),
      event: user.twoFactorEnabled ? 'LOGIN_2FA_OK' : 'LOGIN_OK',
      subjectEmailOrId: email,
      deviceId: deviceIdentifier,
      ipHash,
      status: 'SUCCESS',
      detail: `device:${deviceName}`,
    });

    return c.json({
      access_token: accessToken,
      expires_in: ACCESS_TOKEN_TTL_SEC,
      token_type: 'Bearer',
      refresh_token: refreshToken,
      Key: user.key,
      PrivateKey: user.privateKey,
      Kdf: user.kdf,
      KdfIterations: user.kdfIterations,
      KdfMemory: user.kdfMemory,
      KdfParallelism: user.kdfParallelism,
      ResetMasterPassword: false,
      ForcePasswordReset: false,
      MasterPasswordPolicy: { Object: 'masterPasswordPolicy' },
      AccountKeys: buildAccountKeys(user),
      UserDecryptionOptions: buildUserDecryptionOptions(user),
      scope: 'api offline_access',
      ...(issuedTwoFactorToken ? { TwoFactorToken: issuedTwoFactorToken } : {}),
    });
  }

  app.post('/identity/connect/token', enforceBodyLimit(BODY_LIMITS.LOGIN), handleConnectToken);
  app.post('/connect/token', enforceBodyLimit(BODY_LIMITS.LOGIN), handleConnectToken);

  // Account Profile & Revision
  app.get('/api/accounts/revision-date', requireAuth, async (c) => {
    const kv = c.get('kv');
    const { user } = c.get('auth');
    const key = `bw:revision_date:${user.id}`;
    const cached = await kv.get(key);
    const cachedNum = cached ? Number(cached) || 0 : 0;
    const rev = Math.max(user.revisionDate, cachedNum);
    if (!cached) {
      await kv.putIfAbsent(key, String(rev));
    }
    return c.json(rev);
  });

  app.get('/api/accounts/profile', requireAuth, (c) => {
    return c.json(serializeProfile(c.get('auth').user));
  });

  app.post(
    '/api/accounts/verify-password',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const kv = c.get('kv');
      const { user } = c.get('auth');
      const ipHash = await getIpHash(c);
      const burst = await consumeRateLimitBucket(
        kv,
        `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
        30,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!burst.allowed) {
        c.header('Retry-After', String(burst.retryAfterSeconds));
        return c.json(bwError('Too many verification attempts. Try again later.'), 429);
      }
      const buckets = await makeAuthBuckets('verify_pw', ipHash, user.email, {
        ipMax: 25,
        acctMax: 20,
        ipAcctMax: 10,
      });
      const rl = await checkRateLimitBuckets(kv, buckets);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(bwError('Too many failed password attempts. Try again later.'), 429);
      }

      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = VerifyPasswordSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid password payload.'), 400);
      }
      const ok = await verifyMasterPasswordServer(
        parsed.data.masterPasswordHash,
        user.masterPasswordSalt,
        user.masterPasswordHash,
      );
      if (!ok) {
        await recordRateLimitFailureBuckets(kv, buckets);
        return c.json(bwError('Invalid password.'), 400);
      }
      await resetRateLimitBucketsOnSuccess(kv, buckets);
      return c.json({});
    },
  );

  app.post(
    '/api/accounts/password',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const kv = c.get('kv');
      const { user, deviceId, storage } = c.get('auth');
      const ipHash = await getIpHash(c);
      const burst = await consumeRateLimitBucket(
        kv,
        `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
        30,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!burst.allowed) {
        c.header('Retry-After', String(burst.retryAfterSeconds));
        return c.json(bwError('Too many requests. Try again later.'), 429);
      }
      const buckets = await makeAuthBuckets('pw_change', ipHash, user.email, {
        ipMax: 25,
        acctMax: 20,
        ipAcctMax: 10,
      });
      const rl = await checkRateLimitBuckets(kv, buckets);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(bwError('Too many failed password attempts. Try again later.'), 429);
      }

      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = ChangePasswordSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid password update payload.'), 400);
      }
      const body = parsed.data;

      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const freshUser = await storage.getUserById(user.id);
        if (
          !freshUser ||
          freshUser.securityStamp !== user.securityStamp ||
          (freshUser.authGeneration ?? 1) !== (user.authGeneration ?? 1)
        ) {
          return c.json(bwError('Session superseded by a concurrent security change.'), 401);
        }

        const ok = await verifyMasterPasswordServer(
          body.masterPasswordHash,
          freshUser.masterPasswordSalt,
          freshUser.masterPasswordHash,
        );
        if (!ok) {
          await recordRateLimitFailureBuckets(kv, buckets);
          return c.json(bwError('Invalid password update payload.'), 400);
        }
        await resetRateLimitBucketsOnSuccess(kv, buckets);

        const newSalt = generateRandomToken(16);
        const newServerHash = await hashMasterPasswordServer(
          body.newMasterPasswordHash,
          newSalt,
        );
        const nowMs = Date.now();
        const updated: BwUserRecord = {
          ...freshUser,
          masterPasswordSalt: newSalt,
          masterPasswordHash: newServerHash,
          key: body.key,
          masterPasswordHint:
            body.masterPasswordHint !== undefined
              ? body.masterPasswordHint
              : freshUser.masterPasswordHint,
          securityStamp: generateUuid(),
          authGeneration: (freshUser.authGeneration ?? 1) + 1,
          revisionDate: nowMs,
          updatedAt: new Date(nowMs).toISOString(),
        };
        await storage.saveUser(updated);
        await bumpUserRevision(kv, freshUser.id);
        await revokeAllUserSessions(kv, freshUser.id, { clearRemembered2fa: false });

        await recordSecurityAudit({
          kv,
          storage,
          event: 'PASSWORD_CHANGED',
          subjectEmailOrId: freshUser.email,
          deviceId,
          ipHash,
          status: 'SUCCESS',
        });
        return c.json({});
      });
    },
  );

  app.post(
    '/api/accounts/kdf',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const kv = c.get('kv');
      const { user, deviceId, storage } = c.get('auth');
      const ipHash = await getIpHash(c);
      const burst = await consumeRateLimitBucket(
        kv,
        `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
        30,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!burst.allowed) {
        c.header('Retry-After', String(burst.retryAfterSeconds));
        return c.json(bwError('Too many requests. Try again later.'), 429);
      }
      const buckets = await makeAuthBuckets('kdf_change', ipHash, user.email, {
        ipMax: 25,
        acctMax: 20,
        ipAcctMax: 10,
      });
      const rl = await checkRateLimitBuckets(kv, buckets);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(bwError('Too many failed password attempts. Try again later.'), 429);
      }

      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = ChangeKdfSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid KDF update payload.'), 400);
      }
      const body = parsed.data;

      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const freshUser = await storage.getUserById(user.id);
        if (
          !freshUser ||
          freshUser.securityStamp !== user.securityStamp ||
          (freshUser.authGeneration ?? 1) !== (user.authGeneration ?? 1)
        ) {
          return c.json(bwError('Session superseded by a concurrent security change.'), 401);
        }

        const currentPw = body.masterPasswordHash ?? '';
        const ok = await verifyMasterPasswordServer(
          currentPw,
          freshUser.masterPasswordSalt,
          freshUser.masterPasswordHash,
        );
        if (!ok) {
          await recordRateLimitFailureBuckets(kv, buckets);
          return c.json(bwError('Invalid master password.'), 400);
        }
        await resetRateLimitBucketsOnSuccess(kv, buckets);

        const newPw =
          body.authenticationData?.masterPasswordHash ?? body.newMasterPasswordHash;
        const newKey = body.unlockData?.masterPasswordUserKey ?? body.key;
        if (!newPw || !newKey) {
          return c.json(bwError('Missing updated KDF key data.'), 400);
        }

        const nextKdf = body.authenticationData?.kdf ?? body.kdf ?? freshUser.kdf;
        const nextKdfIterations =
          body.authenticationData?.kdfIterations ??
          body.kdfIterations ??
          freshUser.kdfIterations;
        const nextKdfMemory =
          body.authenticationData?.kdfMemory !== undefined
            ? body.authenticationData.kdfMemory
            : body.kdfMemory !== undefined
              ? body.kdfMemory
              : nextKdf === 0
                ? null
                : freshUser.kdfMemory;
        const nextKdfParallelism =
          body.authenticationData?.kdfParallelism !== undefined
            ? body.authenticationData.kdfParallelism
            : body.kdfParallelism !== undefined
              ? body.kdfParallelism
              : nextKdf === 0
                ? null
                : freshUser.kdfParallelism;

        const kdfCheck = validateBwKdfParams({
          kdf: nextKdf,
          kdfIterations: nextKdfIterations,
          kdfMemory: nextKdfMemory,
          kdfParallelism: nextKdfParallelism,
        });
        if (!kdfCheck.ok) {
          return c.json(bwError(kdfCheck.error), 400);
        }

        const newSalt = generateRandomToken(16);
        const newServerHash = await hashMasterPasswordServer(newPw, newSalt);
        const nowMs = Date.now();

        const updated: BwUserRecord = {
          ...freshUser,
          masterPasswordSalt: newSalt,
          masterPasswordHash: newServerHash,
          key: newKey,
          kdf: nextKdf,
          kdfIterations: nextKdfIterations,
          kdfMemory: nextKdfMemory,
          kdfParallelism: nextKdfParallelism,
          securityStamp: generateUuid(),
          authGeneration: (freshUser.authGeneration ?? 1) + 1,
          revisionDate: nowMs,
          updatedAt: new Date(nowMs).toISOString(),
        };
        await storage.saveUser(updated);
        await bumpUserRevision(kv, freshUser.id);
        await revokeAllUserSessions(kv, freshUser.id, { clearRemembered2fa: false });

        await recordSecurityAudit({
          kv,
          storage,
          event: 'KDF_CHANGED',
          subjectEmailOrId: freshUser.email,
          deviceId,
          ipHash,
          status: 'SUCCESS',
        });
        return c.json({});
      });
    },
  );

  // Two-Factor Management
  app.get('/api/two-factor', requireAuth, (c) => {
    const { user } = c.get('auth');
    return c.json({
      data: [
        {
          enabled: user.twoFactorEnabled,
          type: 0,
          object: 'twoFactorProvider',
        },
      ],
      object: 'list',
      continuationToken: null,
    });
  });

  app.post(
    '/api/two-factor/get-authenticator',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const { user, storage } = c.get('auth');
      const kv = c.get('kv');
      const keyring = c.get('keyring');
      const ipHash = await getIpHash(c);
      const burst = await consumeRateLimitBucket(
        kv,
        `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
        30,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!burst.allowed) {
        c.header('Retry-After', String(burst.retryAfterSeconds));
        return c.json(bwError('Too many requests. Try again later.'), 429);
      }
      const buckets = await makeAuthBuckets('2fa_manage', ipHash, user.email, {
        ipMax: 25,
        acctMax: 20,
        ipAcctMax: 10,
      });
      const rl = await checkRateLimitBuckets(kv, buckets);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(bwError('Too many failed attempts. Try again later.'), 429);
      }

      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = TwoFactorGetAuthSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid payload.'), 400);
      }

      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const freshUser = await storage.getUserById(user.id);
        if (
          !freshUser ||
          freshUser.securityStamp !== user.securityStamp ||
          (freshUser.authGeneration ?? 1) !== (user.authGeneration ?? 1)
        ) {
          return c.json(bwError('Session superseded by a concurrent security change.'), 401);
        }

        const ok = await verifyMasterPasswordServer(
          parsed.data.masterPasswordHash,
          freshUser.masterPasswordSalt,
          freshUser.masterPasswordHash,
        );
        if (!ok) {
          await recordRateLimitFailureBuckets(kv, buckets);
          return c.json(bwError('Invalid password.'), 400);
        }
        await resetRateLimitBucketsOnSuccess(kv, buckets);

        let secret: string;
        if (freshUser.twoFactorEnabled && freshUser.encryptedTotpSecret) {
          secret = await decryptAtRest(
            keyring,
            freshUser.encryptedTotpSecret,
            totpAad(freshUser.id),
            'totp',
          );
        } else {
          secret = generateTotpSecret(20);
          const pendingEnc = await encryptAtRest(
            keyring,
            secret,
            totpAad(freshUser.id),
            'totp',
          );
          await storage.saveUser({
            ...freshUser,
            pendingEncryptedTotpSecret: pendingEnc,
            updatedAt: new Date().toISOString(),
          });
        }

        return c.json({
          enabled: freshUser.twoFactorEnabled,
          key: secret,
          object: 'twoFactorAuthenticator',
        });
      });
    },
  );

  async function enableAuthenticator(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, deviceId, storage } = c.get('auth');
    const kv = c.get('kv');
    const keyring = c.get('keyring');
    const ipHash = await getIpHash(c);
    const burst = await consumeRateLimitBucket(
      kv,
      `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
      30,
      RATE_LIMIT_WINDOW_SEC,
    );
    if (!burst.allowed) {
      c.header('Retry-After', String(burst.retryAfterSeconds));
      return c.json(bwError('Too many requests. Try again later.'), 429);
    }
    const buckets = await makeAuthBuckets('2fa_manage', ipHash, user.email, {
      ipMax: 25,
      acctMax: 20,
      ipAcctMax: 10,
    });
    const rl = await checkRateLimitBuckets(kv, buckets);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json(bwError('Too many failed attempts. Try again later.'), 429);
    }

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = TwoFactorEnableSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(bwError('Invalid verification payload.'), 400);
    }
    const body = parsed.data;

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const freshUser = await storage.getUserById(user.id);
      if (
        !freshUser ||
        freshUser.securityStamp !== user.securityStamp ||
        (freshUser.authGeneration ?? 1) !== (user.authGeneration ?? 1)
      ) {
        return c.json(bwError('Session superseded by a concurrent security change.'), 401);
      }

      const ok = await verifyMasterPasswordServer(
        body.masterPasswordHash,
        freshUser.masterPasswordSalt,
        freshUser.masterPasswordHash,
      );
      if (!ok) {
        await recordRateLimitFailureBuckets(kv, buckets);
        return c.json(bwError('Invalid password.'), 400);
      }

      const encryptedPending =
        freshUser.pendingEncryptedTotpSecret ?? freshUser.encryptedTotpSecret;
      let secret: string | undefined;
      if (encryptedPending) {
        secret = await decryptAtRest(keyring, encryptedPending, totpAad(freshUser.id), 'totp');
      } else if (body.key) {
        try {
          const decoded = base32ToBytes(body.key);
          if (decoded.byteLength < 16) {
            return c.json(bwError('TOTP key must be at least 128 bits.'), 400);
          }
          secret = body.key.toUpperCase().replace(/[\s=-]+/g, '');
        } catch {
          return c.json(bwError('Invalid Base32 TOTP key.'), 400);
        }
      }
      if (!secret) {
        return c.json(bwError('No TOTP key initialized.'), 400);
      }

      const verified = verifyTotpCode(secret, body.token, { window: 1 });
      if (!verified.valid || verified.matchedCounter === undefined) {
        await recordRateLimitFailureBuckets(kv, buckets);
        return c.json(bwError('Invalid verification code.'), 400);
      }
      await resetRateLimitBucketsOnSuccess(kv, buckets);

      const replayOk = await kv.putIfAbsent(
        `bw:totp:used:${freshUser.id}:${verified.matchedCounter}`,
        '1',
        { expirationTtl: 120 },
      );
      if (!replayOk) {
        return c.json(bwError('Verification code already used.'), 400);
      }

      const recoveryCode = generateRandomToken(16).toUpperCase().replace(/[^A-Z0-9]/g, '');
      const encryptedTotpSecret = await encryptAtRest(
        keyring,
        secret,
        totpAad(freshUser.id),
        'totp',
      );
      const nowMs = Date.now();
      await storage.saveUser({
        ...freshUser,
        twoFactorEnabled: true,
        encryptedTotpSecret,
        pendingEncryptedTotpSecret: undefined,
        recoveryCodeHash: hashRecoveryCode(recoveryCode, freshUser.id),
        revisionDate: nowMs,
        updatedAt: new Date(nowMs).toISOString(),
      });
      await bumpUserRevision(kv, freshUser.id);

      await recordSecurityAudit({
        kv,
        storage,
        event: 'TWO_FACTOR_ENABLED',
        subjectEmailOrId: freshUser.email,
        deviceId,
        ipHash: await getIpHash(c),
        status: 'SUCCESS',
      });

      return c.json({
        enabled: true,
        key: secret,
        recoveryCode,
        object: 'twoFactorAuthenticator',
      });
    });
  }

  app.put(
    '/api/two-factor/authenticator',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    enableAuthenticator,
  );
  app.post(
    '/api/two-factor/authenticator',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    enableAuthenticator,
  );

  async function disableTwoFactor(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, deviceId, storage } = c.get('auth');
    const kv = c.get('kv');
    const ipHash = await getIpHash(c);
    const burst = await consumeRateLimitBucket(
      kv,
      `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
      30,
      RATE_LIMIT_WINDOW_SEC,
    );
    if (!burst.allowed) {
      c.header('Retry-After', String(burst.retryAfterSeconds));
      return c.json(bwError('Too many requests. Try again later.'), 429);
    }
    const buckets = await makeAuthBuckets('2fa_manage', ipHash, user.email, {
      ipMax: 25,
      acctMax: 20,
      ipAcctMax: 10,
    });
    const rl = await checkRateLimitBuckets(kv, buckets);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json(bwError('Too many failed attempts. Try again later.'), 429);
    }

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
    const parsed = TwoFactorDisableSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(bwError('Invalid payload.'), 400);
    }

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const freshUser = await storage.getUserById(user.id);
      if (
        !freshUser ||
        freshUser.securityStamp !== user.securityStamp ||
        (freshUser.authGeneration ?? 1) !== (user.authGeneration ?? 1)
      ) {
        return c.json(bwError('Session superseded by a concurrent security change.'), 401);
      }

      const ok = await verifyMasterPasswordServer(
        parsed.data.masterPasswordHash,
        freshUser.masterPasswordSalt,
        freshUser.masterPasswordHash,
      );
      if (!ok) {
        await recordRateLimitFailureBuckets(kv, buckets);
        return c.json(bwError('Invalid password.'), 400);
      }
      await resetRateLimitBucketsOnSuccess(kv, buckets);

      const nowMs = Date.now();
      await storage.saveUser({
        ...freshUser,
        twoFactorEnabled: false,
        encryptedTotpSecret: undefined,
        pendingEncryptedTotpSecret: undefined,
        recoveryCodeHash: undefined,
        revisionDate: nowMs,
        updatedAt: new Date(nowMs).toISOString(),
      });
      await bumpUserRevision(kv, freshUser.id);
      await clearRememberedTwoFactor(kv, freshUser.id);

      await recordSecurityAudit({
        kv,
        storage,
        event: 'TWO_FACTOR_DISABLED',
        subjectEmailOrId: freshUser.email,
        deviceId,
        ipHash: await getIpHash(c),
        status: 'SUCCESS',
      });

      return c.json({
        enabled: false,
        type: parsed.data.type ?? 0,
        object: 'twoFactorProvider',
      });
    });
  }

  app.put(
    '/api/two-factor/disable',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    disableTwoFactor,
  );
  app.post(
    '/api/two-factor/disable',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    disableTwoFactor,
  );

  app.post(
    '/api/two-factor/get-recover',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const { user, storage } = c.get('auth');
      const kv = c.get('kv');
      const ipHash = await getIpHash(c);
      const burst = await consumeRateLimitBucket(
        kv,
        `bw:rl:auth_secret_burst:${user.id}:${ipHash}`,
        30,
        RATE_LIMIT_WINDOW_SEC,
      );
      if (!burst.allowed) {
        c.header('Retry-After', String(burst.retryAfterSeconds));
        return c.json(bwError('Too many requests. Try again later.'), 429);
      }
      const buckets = await makeAuthBuckets('2fa_manage', ipHash, user.email, {
        ipMax: 25,
        acctMax: 20,
        ipAcctMax: 10,
      });
      const rl = await checkRateLimitBuckets(kv, buckets);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(bwError('Too many failed attempts. Try again later.'), 429);
      }

      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = TwoFactorGetAuthSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid payload.'), 400);
      }
      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const freshUser = await storage.getUserById(user.id);
        if (
          !freshUser ||
          freshUser.securityStamp !== user.securityStamp ||
          (freshUser.authGeneration ?? 1) !== (user.authGeneration ?? 1)
        ) {
          return c.json(bwError('Session superseded by a concurrent security change.'), 401);
        }
        const ok = await verifyMasterPasswordServer(
          parsed.data.masterPasswordHash,
          freshUser.masterPasswordSalt,
          freshUser.masterPasswordHash,
        );
        if (!ok) {
          await recordRateLimitFailureBuckets(kv, buckets);
          return c.json(bwError('Invalid password.'), 400);
        }
        await resetRateLimitBucketsOnSuccess(kv, buckets);
        const code = generateRandomToken(16).toUpperCase().replace(/[^A-Z0-9]/g, '');
        await storage.saveUser({
          ...freshUser,
          recoveryCodeHash: hashRecoveryCode(code, freshUser.id),
          updatedAt: new Date().toISOString(),
        });
        return c.json({ code, object: 'twoFactorRecover' });
      });
    },
  );

  app.post(
    '/api/two-factor/recover',
    enforceBodyLimit(BODY_LIMITS.AUTH_SMALL),
    async (c) => {
      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH_SMALL);
      const parsed = TwoFactorRecoverSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid recovery payload.'), 400);
      }
      const body = parsed.data;
      const kv = c.get('kv');
      const ipHash = await getIpHash(c);
      const email = body.email.trim().toLowerCase();

      const recBuckets = await makeAuthBuckets('recover', ipHash, email, {
        ipMax: 15,
        acctMax: 10,
        ipAcctMax: MAX_LOGIN_ATTEMPTS,
      });
      const rl = await checkRateLimitBuckets(kv, recBuckets);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(
          bwError('Too many recovery attempts. Try again later.'),
          429,
        );
      }

      let storage: BitwardenStorageAdapter;
      try {
        storage = (await resolveStorage(c, { email })).storage;
      } catch (err) {
        if (err instanceof StorageNotConnectedError) {
          return c.json(bwError(err.message), 400);
        }
        throw err;
      }

      const initialUser = await storage.getUserByEmail(email);
      if (!initialUser) {
        await recordRateLimitFailureBuckets(kv, recBuckets);
        await recordSecurityAudit({
          kv,
          storage,
          event: 'TWO_FACTOR_RECOVERY_FAIL',
          subjectEmailOrId: email,
          deviceId: 'recovery',
          ipHash,
          status: 'FAILURE',
        });
        return c.json(bwError('Invalid credentials.'), 400);
      }

      return withLockedStorage(kv, { userId: initialUser.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, email, storage);
        const user = await storage.getUserById(initialUser.id);
        if (
          !user ||
          !user.recoveryCodeHash ||
          !(await verifyMasterPasswordServer(
            body.masterPasswordHash,
            user.masterPasswordSalt,
            user.masterPasswordHash,
          ))
        ) {
          await recordRateLimitFailureBuckets(kv, recBuckets);
          await recordSecurityAudit({
            kv,
            storage,
            event: 'TWO_FACTOR_RECOVERY_FAIL',
            subjectEmailOrId: email,
            deviceId: 'recovery',
            ipHash,
            status: 'FAILURE',
          });
          return c.json(bwError('Invalid credentials.'), 400);
        }

        const candidateHash = hashRecoveryCode(body.recoveryCode, user.id);
        if (!constantTimeEqualStrings(candidateHash, user.recoveryCodeHash)) {
          await recordRateLimitFailureBuckets(kv, recBuckets);
          await recordSecurityAudit({
            kv,
            storage,
            event: 'TWO_FACTOR_RECOVERY_FAIL',
            subjectEmailOrId: email,
            deviceId: 'recovery',
            ipHash,
            status: 'FAILURE',
          });
          return c.json(bwError('Invalid recovery code.'), 400);
        }

        await resetRateLimitBucketsOnSuccess(kv, recBuckets);

        const nowMs = Date.now();
        await storage.saveUser({
          ...user,
          twoFactorEnabled: false,
          encryptedTotpSecret: undefined,
          pendingEncryptedTotpSecret: undefined,
          recoveryCodeHash: undefined,
          securityStamp: generateUuid(),
          authGeneration: (user.authGeneration ?? 1) + 1,
          revisionDate: nowMs,
          updatedAt: new Date(nowMs).toISOString(),
        });
        await bumpUserRevision(kv, user.id);
        await revokeAllUserSessions(kv, user.id, { clearRemembered2fa: true });

        await recordSecurityAudit({
          kv,
          storage,
          event: 'TWO_FACTOR_RECOVERED',
          subjectEmailOrId: email,
          deviceId: 'recovery',
          ipHash,
          status: 'SUCCESS',
        });
        return c.json({});
      });
    },
  );

  // Sync
  app.get('/api/sync', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const [folders, ciphers] = await Promise.all([
      storage.listFolders(user.id),
      storage.listCiphers(user.id),
    ]);
    return c.json(serializeSync(user, folders, ciphers));
  });

  // Folders CRUD (strictly scoped by user.id)
  app.get('/api/folders', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const folders = await storage.listFolders(user.id);
    return c.json({
      data: folders.map(serializeFolder),
      object: 'list',
      continuationToken: null,
    });
  });

  app.get('/api/folders/:id', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid folder id'), 400);
    const found = await storage.getFolderById(user.id, idCheck.data);
    if (!found) return c.json(bwError('Folder not found'), 404);
    return c.json(serializeFolder(found));
  });

  app.post(
    '/api/folders',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.FOLDER),
    async (c) => {
      const { user, storage } = c.get('auth');
      const kv = c.get('kv');
      const rawBody = await readBoundedJson(c, BODY_LIMITS.FOLDER);
      const parsed = FolderInputSchema.safeParse(rawBody);
      if (!parsed.success) return c.json(bwError('Folder name is required'), 400);

      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const folder: BwFolderRecord = {
          id: generateUuid(),
          userId: user.id,
          name: parsed.data.name,
          revisionDate: new Date().toISOString(),
        };
        await storage.upsertFolder(folder);
        await bumpUserRevision(kv, user.id);
        return c.json(serializeFolder(folder));
      });
    },
  );

  async function updateFolder(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid folder id'), 400);
    const rawBody = await readBoundedJson(c, BODY_LIMITS.FOLDER);
    const parsed = FolderInputSchema.partial().safeParse(rawBody);
    if (!parsed.success) return c.json(bwError('Invalid folder payload'), 400);

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const existing = await storage.getFolderById(user.id, idCheck.data);
      if (!existing) return c.json(bwError('Folder not found'), 404);

      const updated: BwFolderRecord = {
        ...existing,
        name: parsed.data.name ?? existing.name,
        revisionDate: new Date().toISOString(),
      };
      await storage.upsertFolder(updated);
      await bumpUserRevision(kv, user.id);
      return c.json(serializeFolder(updated));
    });
  }

  app.put('/api/folders/:id', requireAuth, enforceBodyLimit(BODY_LIMITS.FOLDER), updateFolder);
  app.post('/api/folders/:id', requireAuth, enforceBodyLimit(BODY_LIMITS.FOLDER), updateFolder);

  app.delete('/api/folders/:id', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid folder id'), 400);
    const id = idCheck.data;

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const existingFolder = await storage.getFolderById(user.id, id);
      if (!existingFolder) {
        return c.json(bwError('Folder not found'), 404);
      }

      const ciphers = await storage.listCiphers(user.id);
      const affected = ciphers
        .filter((cipher) => cipher.folderId === id)
        .map((cipher) => ({
          ...cipher,
          folderId: null,
          revisionDate: new Date().toISOString(),
        }));
      if (affected.length > 0) {
        await storage.upsertCiphers(affected);
      }
      await storage.deleteFolder(user.id, id);
      await bumpUserRevision(kv, user.id);
      return c.json({});
    });
  });

  // Ciphers CRUD (strictly scoped by user.id)
  app.get('/api/ciphers', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const ciphers = await storage.listCiphers(user.id);
    return c.json({
      data: ciphers.map((item) => serializeCipher(item, true)),
      object: 'list',
      continuationToken: null,
    });
  });

  app.get('/api/ciphers/:id', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid cipher id'), 400);
    const found = await storage.getCipherById(user.id, idCheck.data);
    if (!found) return c.json(bwError('Cipher not found'), 404);
    return c.json(serializeCipher(found, true));
  });

  async function assertOwnedFolderIfSet(
    storage: BitwardenStorageAdapter,
    userId: string,
    folderId: string | null | undefined,
  ): Promise<boolean> {
    if (!folderId) return true;
    const found = await storage.getFolderById(userId, folderId);
    return found !== null;
  }

  async function createCipher(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const rawBody = await readBoundedJson(c, BODY_LIMITS.CIPHER);
    const parsed = CipherPayloadSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        bwError(parsed.error.issues[0]?.message ?? 'Invalid cipher payload'),
        400,
      );
    }
    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const cipher = buildCipherFromPayload(user.id, parsed.data as Record<string, unknown>);
      if (!(await assertOwnedFolderIfSet(storage, user.id, cipher.folderId))) {
        return c.json(bwError('Referenced folder does not exist'), 400);
      }
      await storage.upsertCiphers([cipher]);
      await bumpUserRevision(kv, user.id);
      return c.json(serializeCipher(cipher, true));
    });
  }

  app.post('/api/ciphers', requireAuth, enforceBodyLimit(BODY_LIMITS.CIPHER), createCipher);
  app.post(
    '/api/ciphers/create',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.CIPHER),
    createCipher,
  );

  // Move ciphers to folder (must be registered before /api/ciphers/:id)
  async function moveCiphers(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const rawBody = await readBoundedJson(c, BODY_LIMITS.BULK_IDS);
    const parsed = MoveCiphersSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(bwError('Invalid move payload'), 400);
    }
    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      if (!(await assertOwnedFolderIfSet(storage, user.id, parsed.data.folderId))) {
        return c.json(bwError('Target folder does not exist'), 400);
      }

      const idSet = new Set(parsed.data.ids);
      const ciphers = await storage.listCiphers(user.id);
      const nowIso = new Date().toISOString();
      const updates = ciphers
        .filter((item) => idSet.has(item.id))
        .map((item) => ({
          ...item,
          folderId: parsed.data.folderId ?? null,
          revisionDate: nowIso,
        }));
      if (updates.length > 0) {
        await storage.upsertCiphers(updates);
        await bumpUserRevision(kv, user.id);
      }
      return c.json({});
    });
  }

  app.put('/api/ciphers/move', requireAuth, enforceBodyLimit(BODY_LIMITS.BULK_IDS), moveCiphers);
  app.post('/api/ciphers/move', requireAuth, enforceBodyLimit(BODY_LIMITS.BULK_IDS), moveCiphers);

  // Bulk Import (chunked & capped)
  app.post(
    '/api/ciphers/import',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.IMPORT),
    async (c) => {
      const { user, storage } = c.get('auth');
      const kv = c.get('kv');
      const rawBody = await readBoundedJson(c, BODY_LIMITS.IMPORT);
      const parsed = ImportVaultSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(
          bwError(parsed.error.issues[0]?.message ?? 'Invalid import payload'),
          400,
        );
      }
      const body = parsed.data;

      const chunkSize = Math.min(
        500,
        Math.max(1, Math.floor(options.importChunkSize ?? IMPORT_CHUNK_SIZE)),
      );

      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const [existingFolders, existingCiphers] = await Promise.all([
          storage.listFolders(user.id),
          storage.listCiphers(user.id),
        ]);
        const existingFoldersById = new Map(existingFolders.map((f) => [f.id, f]));
        const existingFoldersByName = new Map(existingFolders.map((f) => [f.name, f]));
        const ownedFolderIds = new Set(existingFolders.map((f) => f.id));
        const folderNameCounts = new Map<string, number>();

        const nowIso = new Date().toISOString();
        const createdFolders: BwFolderRecord[] = [];
        const foldersToInsert: BwFolderRecord[] = [];
        for (const f of body.folders ?? []) {
          const occ = folderNameCounts.get(f.name) ?? 0;
          folderNameCounts.set(f.name, occ + 1);
          const detFolderId = await deterministicImportUuid(
            user.id,
            'folder',
            `${occ}:${f.name}`,
          );
          const existingFolder =
            existingFoldersById.get(detFolderId) ??
            (occ === 0 ? existingFoldersByName.get(f.name) : undefined);
          if (existingFolder) {
            createdFolders.push(existingFolder);
            continue;
          }
          const folder: BwFolderRecord = {
            id: detFolderId,
            userId: user.id,
            name: f.name,
            revisionDate: nowIso,
          };
          existingFoldersById.set(folder.id, folder);
          if (!existingFoldersByName.has(folder.name)) {
            existingFoldersByName.set(folder.name, folder);
          }
          ownedFolderIds.add(folder.id);
          foldersToInsert.push(folder);
          createdFolders.push(folder);
        }

        if (foldersToInsert.length > 0) {
          await storage.upsertFolders(foldersToInsert);
        }

        const folderRelMap = new Map<number, string>();
        for (const rel of body.folderRelationships ?? []) {
          const targetFolder = createdFolders[rel.value];
          if (targetFolder) {
            folderRelMap.set(rel.key, targetFolder.id);
          }
        }

        const existingCiphersById = new Map(existingCiphers.map((c) => [c.id, c]));
        const cipherFingerprintCounts = new Map<string, number>();
        const ciphersToInsert: BwCipherRecord[] = [];

        const rawCiphers = body.ciphers ?? [];
        for (let idx = 0; idx < rawCiphers.length; idx++) {
          const rawCipher = rawCiphers[idx]!;
          const mappedFolderId = folderRelMap.get(idx);
          const rawFolderId =
            typeof rawCipher.folderId === 'string' && ownedFolderIds.has(rawCipher.folderId)
              ? rawCipher.folderId
              : null;
          const folderId = mappedFolderId ?? rawFolderId;

          const typeNum = Number(rawCipher.type ?? 1);
          const normalizedType =
            Number.isInteger(typeNum) && typeNum >= 1 && typeNum <= 5 ? typeNum : 1;
          const canonical = stableCanonicalJson({
            type: normalizedType,
            folderId,
            name: rawCipher.name ?? null,
            notes: rawCipher.notes ?? null,
            key: rawCipher.key ?? null,
            fields: rawCipher.fields ?? null,
            login: normalizedType === 1 ? (rawCipher.login ?? null) : null,
            secureNote: normalizedType === 2 ? (rawCipher.secureNote ?? null) : null,
            card: normalizedType === 3 ? (rawCipher.card ?? null) : null,
            identity: normalizedType === 4 ? (rawCipher.identity ?? null) : null,
            sshKey: normalizedType === 5 ? (rawCipher.sshKey ?? null) : null,
            favorite: Boolean(rawCipher.favorite ?? false),
            reprompt: Number(rawCipher.reprompt ?? 0),
            passwordHistory: rawCipher.passwordHistory ?? null,
          });
          const occ = cipherFingerprintCounts.get(canonical) ?? 0;
          cipherFingerprintCounts.set(canonical, occ + 1);
          const detCipherId = await deterministicImportUuid(
            user.id,
            'cipher',
            `${occ}:${canonical}`,
          );

          const existing = existingCiphersById.get(detCipherId);
          if (
            existing &&
            existing.folderId === folderId &&
            existing.deletedDate === null
          ) {
            continue;
          }

          const cipher = buildCipherFromPayload(
            user.id,
            {
              ...rawCipher,
              folderId,
            },
            existing,
          );
          cipher.id = detCipherId;
          cipher.deletedDate = null;
          ciphersToInsert.push(cipher);
        }

        let committedCipherChunks = 0;
        try {
          for (let i = 0; i < ciphersToInsert.length; i += chunkSize) {
            await storage.upsertCiphers(ciphersToInsert.slice(i, i + chunkSize));
            committedCipherChunks += 1;
          }
        } catch (err) {
          // Do not delete deterministic folders on ambiguous/timeout errors; retry is idempotent.
          if (committedCipherChunks > 0) {
            await bumpUserRevision(kv, user.id).catch(() => {});
          }
          throw err;
        }
        await bumpUserRevision(kv, user.id);
        return c.json({});
      });
    },
  );

  // Soft Delete & Restore (bulk must be registered before :id)
  app.put(
    '/api/ciphers/delete',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.BULK_IDS),
    async (c) => {
      const { user, storage } = c.get('auth');
      const kv = c.get('kv');
      const rawBody = await readBoundedJson(c, BODY_LIMITS.BULK_IDS);
      const parsed = BulkIdsSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid bulk cipher ids'), 400);
      }
      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const idSet = new Set(parsed.data.ids);
        const ciphers = await storage.listCiphers(user.id);
        const nowIso = new Date().toISOString();
        const updates = ciphers
          .filter((item) => idSet.has(item.id))
          .map((item) => ({ ...item, deletedDate: nowIso, revisionDate: nowIso }));
        if (updates.length > 0) {
          await storage.upsertCiphers(updates);
          await bumpUserRevision(kv, user.id);
        }
        return c.json({});
      });
    },
  );

  app.put(
    '/api/ciphers/restore',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.BULK_IDS),
    async (c) => {
      const { user, storage } = c.get('auth');
      const kv = c.get('kv');
      const rawBody = await readBoundedJson(c, BODY_LIMITS.BULK_IDS);
      const parsed = BulkIdsSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(bwError('Invalid bulk cipher ids'), 400);
      }
      return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
        await assertActiveSheetBinding(kv, user.email, storage);
        const idSet = new Set(parsed.data.ids);
        const ciphers = await storage.listCiphers(user.id);
        const nowIso = new Date().toISOString();
        const updates = ciphers
          .filter((item) => idSet.has(item.id))
          .map((item) => ({ ...item, deletedDate: null, revisionDate: nowIso }));
        if (updates.length > 0) {
          await storage.upsertCiphers(updates);
          await bumpUserRevision(kv, user.id);
        }
        return c.json({
          data: updates.map((item) => serializeCipher(item, true)),
          object: 'list',
          continuationToken: null,
        });
      });
    },
  );

  async function deleteManyCiphers(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const rawBody = await readBoundedJson(c, BODY_LIMITS.BULK_IDS);
    const parsed = BulkIdsSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(bwError('Invalid bulk cipher ids'), 400);
    }
    const ids = parsed.data.ids;
    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      if (ids.length > 0) {
        await storage.deleteCiphers(user.id, ids);
        await bumpUserRevision(kv, user.id);
      }
      return c.json({});
    });
  }

  app.delete('/api/ciphers', requireAuth, enforceBodyLimit(BODY_LIMITS.BULK_IDS), deleteManyCiphers);
  app.post('/api/ciphers/delete', requireAuth, enforceBodyLimit(BODY_LIMITS.BULK_IDS), deleteManyCiphers);

  async function updateCipher(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid cipher id'), 400);

    const rawBody = await readBoundedJson(c, BODY_LIMITS.CIPHER);
    const parsed = CipherPayloadSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        bwError(parsed.error.issues[0]?.message ?? 'Invalid cipher payload'),
        400,
      );
    }

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const existing = await storage.getCipherById(user.id, idCheck.data);
      if (!existing) return c.json(bwError('Cipher not found'), 404);

      const updated = buildCipherFromPayload(
        user.id,
        parsed.data as Record<string, unknown>,
        existing,
      );
      if (!(await assertOwnedFolderIfSet(storage, user.id, updated.folderId))) {
        return c.json(bwError('Referenced folder does not exist'), 400);
      }
      await storage.upsertCiphers([updated]);
      await bumpUserRevision(kv, user.id);
      return c.json(serializeCipher(updated, true));
    });
  }

  app.put('/api/ciphers/:id', requireAuth, enforceBodyLimit(BODY_LIMITS.CIPHER), updateCipher);
  app.post('/api/ciphers/:id', requireAuth, enforceBodyLimit(BODY_LIMITS.CIPHER), updateCipher);

  app.put('/api/ciphers/:id/delete', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid cipher id'), 400);

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const existing = await storage.getCipherById(user.id, idCheck.data);
      if (!existing) return c.json(bwError('Cipher not found'), 404);

      const nowIso = new Date().toISOString();
      const updated: BwCipherRecord = {
        ...existing,
        deletedDate: nowIso,
        revisionDate: nowIso,
      };
      await storage.upsertCiphers([updated]);
      await bumpUserRevision(kv, user.id);
      return c.json(serializeCipher(updated, true));
    });
  });

  app.put('/api/ciphers/:id/restore', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid cipher id'), 400);

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const existing = await storage.getCipherById(user.id, idCheck.data);
      if (!existing) return c.json(bwError('Cipher not found'), 404);

      const updated: BwCipherRecord = {
        ...existing,
        deletedDate: null,
        revisionDate: new Date().toISOString(),
      };
      await storage.upsertCiphers([updated]);
      await bumpUserRevision(kv, user.id);
      return c.json(serializeCipher(updated, true));
    });
  });

  async function deleteSingleCipher(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
      keyring: ServerKeyring;
      trustedBaseUrl: string;
    };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const idCheck = safeIdSchema.safeParse(c.req.param('id'));
    if (!idCheck.success) return c.json(bwError('Invalid cipher id'), 400);

    return withLockedStorage(kv, { userId: user.id }, storage, async (storage) => {
      await assertActiveSheetBinding(kv, user.email, storage);
      const existing = await storage.getCipherById(user.id, idCheck.data);
      if (!existing) {
        return c.json(bwError('Cipher not found'), 404);
      }

      await storage.deleteCiphers(user.id, [idCheck.data]);
      await bumpUserRevision(kv, user.id);
      return c.json({});
    });
  }

  app.delete('/api/ciphers/:id', requireAuth, deleteSingleCipher);
  app.post('/api/ciphers/:id/delete', requireAuth, deleteSingleCipher);

  // Audit logs (strictly scoped by user email hash; never leaks shared-Sheet metadata)
  app.get('/api/audit', requireAuth, async (c) => {
    const kv = c.get('kv');
    const { storage, user } = c.get('auth');
    const limitParam = Number(c.req.query('limit') ?? '50');
    const limit = Number.isFinite(limitParam)
      ? Math.min(200, Math.max(1, Math.floor(limitParam)))
      : 50;
    const subjectHash = await pseudonymizeEmail(user.email);
    if (kv.listAuditChain) {
      const scoped = await kv.listAuditChain(limit, { subjectHash });
      return c.json({ entries: scoped, source: 'd1_hash_chain' });
    }
    const rawEntries = await storage.listAuditLogs(Math.min(500, limit * 5));
    const scopedSheetEntries = rawEntries
      .filter((e) => {
        const d = e.detail ?? '';
        return d === subjectHash || d.startsWith(`${subjectHash} `);
      })
      .slice(0, limit);
    return c.json({ entries: scopedSheetEntries, source: 'sheet' });
  });

  return app;
}
