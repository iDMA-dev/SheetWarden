import { Hono, type Context } from 'hono';
import {
  constantTimeEqualStrings,
  hashRecoveryCode,
  verifyTotpCode,
} from '@hugo-pass/crypto-core';
import {
  AuthParamsRequestSchema,
  LoginRequestSchema,
  RefreshTokenRequestSchema,
  RotateMasterRequestSchema,
  SetupVaultRequestSchema,
  SyncPushRequestSchema,
  Verify2FARequestSchema,
  type AuditLogEntry,
  type DeviceSessionInfo,
  type EncryptedVaultItem,
  type SyncConflictItem,
  type VaultMeta,
} from '@hugo-pass/shared-types';
import {
  InvalidJsonPayloadError,
  PayloadTooLargeError,
  enforceBodyLimit,
  readBoundedJson,
} from './security/body-limit.js';
import { signJwt, verifyJwt } from './security/jwt.js';
import {
  checkRateLimitBuckets,
  consumeRateLimitBucket,
  recordRateLimitFailureBuckets,
  resetRateLimitBucketsOnSuccess,
  type RateLimitBucketSpec,
} from './security/rate-limit.js';
import {
  WorkerSecretConfigError,
  assertValidWorkerSecrets,
  decryptServerSecret,
  encryptServerSecret,
  generateRandomToken,
  generateServerSalt,
  hashClientAuthProof,
  sha256Base64Url,
  sha256Hex,
  verifyClientAuthProof,
  type ServerKeyring,
} from './security/server-crypto.js';
import {
  GoogleSheetsStorageAdapter,
  WorkerStorageIntegrityError,
} from './storage/google-sheets.js';
import { MemoryStorageAdapter } from './storage/memory.js';
import type {
  DeviceSessionRecord,
  KVStore,
  ServerAuthRecord,
  VaultCheckpointRecord,
  VaultStorageAdapter,
  WorkerEnv,
} from './types.js';

const ACCESS_TOKEN_TTL_SEC = 15 * 60; // 15 minutes
const MFA_CHALLENGE_TTL_SEC = 3 * 60; // 3 minutes
const DEVICE_SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days
const MAX_LOGIN_ATTEMPTS = 5;
const RATE_LIMIT_WINDOW_SEC = 15 * 60; // 15 minutes

const BODY_LIMITS = {
  AUTH: 16 * 1024,
  SETUP: 32 * 1024,
  SYNC_PUSH: 2 * 1024 * 1024,
} as const;

export interface CreateAppOptions {
  storageFactory?: (env: WorkerEnv, kv: KVStore) => VaultStorageAdapter;
  kvFactory?: (env: WorkerEnv) => KVStore;
}

interface AuthContextVars {
  vaultId: string;
  deviceId: string;
  deviceName: string;
  authGeneration: number;
}

function defaultStorageFactory(
  env: WorkerEnv,
  kv: KVStore,
  keyring: ServerKeyring,
): VaultStorageAdapter {
  const allowPlaintextDev = env.ALLOW_UNENCRYPTED_META_IN_DEV === 'true';
  if (env.STORAGE_MODE === 'memory') {
    return new MemoryStorageAdapter(keyring, { allowPlaintextDev });
  }
  if (
    !env.GOOGLE_SERVICE_ACCOUNT_EMAIL ||
    !env.GOOGLE_PRIVATE_KEY ||
    !env.GOOGLE_SPREADSHEET_ID
  ) {
    throw new Error(
      'Missing Google Sheets configuration (GOOGLE_SERVICE_ACCOUNT_EMAIL, GOOGLE_PRIVATE_KEY, GOOGLE_SPREADSHEET_ID)',
    );
  }
  return new GoogleSheetsStorageAdapter({
    serviceAccountEmail: env.GOOGLE_SERVICE_ACCOUNT_EMAIL,
    privateKeyPem: env.GOOGLE_PRIVATE_KEY,
    spreadsheetId: env.GOOGLE_SPREADSHEET_ID,
    kv,
    serverEncKey: keyring,
    allowPlaintextDev,
  });
}

function parseStrictOrigin(raw: string): URL | null {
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

export function isOriginAllowed(
  origin: string,
  allowedCsv: string | undefined,
  allowInsecureHttp = false,
): boolean {
  if (!allowedCsv) return false;
  const parsedOrigin = parseStrictOrigin(origin);
  if (!parsedOrigin) return false;

  const patterns = allowedCsv
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);

  for (const pattern of patterns) {
    if (pattern === 'chrome-extension://*') {
      if (
        parsedOrigin.protocol === 'chrome-extension:' &&
        /^[a-zA-Z0-9-]{8,64}$/.test(parsedOrigin.hostname) &&
        parsedOrigin.port === ''
      ) {
        return true;
      }
      continue;
    }
    if (pattern === 'moz-extension://*') {
      if (
        parsedOrigin.protocol === 'moz-extension:' &&
        /^[a-zA-Z0-9-]{8,64}$/.test(parsedOrigin.hostname) &&
        parsedOrigin.port === ''
      ) {
        return true;
      }
      continue;
    }
    if (pattern === 'http://localhost:*') {
      if (
        parsedOrigin.protocol === 'http:' &&
        (parsedOrigin.hostname === 'localhost' || parsedOrigin.hostname === '127.0.0.1') &&
        (parsedOrigin.port === '' || /^\d{1,5}$/.test(parsedOrigin.port))
      ) {
        return true;
      }
      continue;
    }

    const parsedPattern = parseStrictOrigin(pattern);
    if (!parsedPattern) continue;
    if (
      parsedPattern.protocol === 'http:' &&
      parsedPattern.hostname !== 'localhost' &&
      parsedPattern.hostname !== '127.0.0.1' &&
      !allowInsecureHttp
    ) {
      continue;
    }
    if (
      parsedOrigin.protocol === parsedPattern.protocol &&
      parsedOrigin.hostname.toLowerCase() === parsedPattern.hostname.toLowerCase() &&
      parsedOrigin.port === parsedPattern.port
    ) {
      return true;
    }
  }
  return false;
}

async function getClientIpHash(c: Context): Promise<string> {
  const rawIp =
    c.req.header('CF-Connecting-IP') ??
    c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ??
    'unknown';
  const digest = await sha256Hex(rawIp);
  return digest.slice(0, 16);
}

function totpAad(vaultId: string): string {
  return `hugo-pass:totp-secret:v1:${vaultId}`;
}

function checkpointKey(vaultId: string): string {
  return `vault:checkpoint:${vaultId}`;
}

async function computeItemsDigest(items: EncryptedVaultItem[]): Promise<string> {
  const canonical = [...items]
    .sort((a, b) => a.itemId.localeCompare(b.itemId))
    .map((i) => `${i.itemId}:${i.version}:${i.deleted ? 1 : 0}:${i.ciphertext}`)
    .join('\n');
  return sha256Hex(canonical);
}

async function writeCheckpoint(
  kv: KVStore,
  meta: VaultMeta,
  authGeneration: number,
  items: EncryptedVaultItem[],
): Promise<void> {
  const itemsDigest = await computeItemsDigest(items);
  const cp: VaultCheckpointRecord = {
    vaultId: meta.vaultId,
    vaultRevision: meta.vaultRevision,
    authGeneration,
    itemsDigest,
    updatedAt: meta.updatedAt,
  };
  await Promise.all([
    kv.put(checkpointKey(meta.vaultId), JSON.stringify(cp)),
    kv.put(
      'vault:revision',
      JSON.stringify({ vaultRevision: meta.vaultRevision, updatedAt: meta.updatedAt }),
    ),
  ]);
}

async function verifyCheckpoint(
  kv: KVStore,
  meta: VaultMeta,
  authRecord: ServerAuthRecord,
  items?: EncryptedVaultItem[],
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const raw = await kv.get(checkpointKey(meta.vaultId));
  if (!raw) {
    return { ok: true };
  }
  let cp: VaultCheckpointRecord;
  try {
    cp = JSON.parse(raw) as VaultCheckpointRecord;
  } catch {
    return { ok: false, reason: 'corrupted_checkpoint' };
  }
  if (cp.vaultId !== meta.vaultId) {
    return { ok: false, reason: 'vault_id_rollback_mismatch' };
  }
  if (meta.vaultRevision < cp.vaultRevision) {
    return { ok: false, reason: 'vault_revision_rollback' };
  }
  if (authRecord.authGeneration < cp.authGeneration) {
    return { ok: false, reason: 'auth_generation_rollback' };
  }
  if (items && meta.vaultRevision === cp.vaultRevision) {
    const digest = await computeItemsDigest(items);
    if (!constantTimeEqualStrings(digest, cp.itemsDigest)) {
      return { ok: false, reason: 'items_digest_mismatch' };
    }
  }
  return { ok: true };
}

async function makeRateBuckets(
  action: string,
  ipHash: string,
  email?: string,
): Promise<RateLimitBucketSpec[]> {
  const buckets: RateLimitBucketSpec[] = [
    {
      key: `rl:${action}:ip:${ipHash}`,
      maxAttempts: 25,
      windowSeconds: RATE_LIMIT_WINDOW_SEC,
      resetOnSuccess: false,
    },
  ];
  if (email) {
    const emailHash = (await sha256Hex(email.trim().toLowerCase())).slice(0, 16);
    buckets.push(
      {
        key: `rl:${action}:acct:${emailHash}`,
        maxAttempts: 20,
        windowSeconds: RATE_LIMIT_WINDOW_SEC,
        resetOnSuccess: false,
      },
      {
        key: `rl:${action}:ip_acct:${ipHash}:${emailHash}`,
        maxAttempts: MAX_LOGIN_ATTEMPTS,
        windowSeconds: RATE_LIMIT_WINDOW_SEC,
        resetOnSuccess: true,
      },
    );
  }
  return buckets;
}

export function createApp(options: CreateAppOptions = {}) {
  const app = new Hono<{
    Bindings: WorkerEnv;
    Variables: {
      auth: AuthContextVars;
      kv: KVStore;
      storage: VaultStorageAdapter;
      keyring: ServerKeyring;
    };
  }>();

  app.onError((err, c) => {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: 'PAYLOAD_TOO_LARGE', message: err.message }, 413);
    }
    if (err instanceof InvalidJsonPayloadError) {
      return c.json({ error: 'BAD_REQUEST', message: err.message }, 400);
    }
    if (err instanceof WorkerStorageIntegrityError) {
      return c.json(
        { error: 'INTEGRITY_FAILURE', message: 'Vault storage integrity check failed' },
        500,
      );
    }
    if (err instanceof WorkerSecretConfigError) {
      return c.json(
        { error: 'CONFIG_ERROR', message: 'Server security configuration error' },
        500,
      );
    }
    return c.json({ error: 'INTERNAL_ERROR', message: 'Internal server error' }, 500);
  });

  // 1. Validate critical secrets on every request (fail closed)
  app.use('*', async (c, next) => {
    const keyring = assertValidWorkerSecrets(c.env);
    c.set('keyring', keyring);
    await next();
  });

  // 2. Security headers & strict CORS
  app.use('*', async (c, next) => {
    const origin = c.req.header('Origin');
    const allowedOrigins = c.env?.ALLOWED_ORIGINS;
    const allowInsecureHttp = c.env?.ALLOW_INSECURE_HTTP === 'true';
    const originAllowed = origin
      ? isOriginAllowed(origin, allowedOrigins, allowInsecureHttp)
      : false;

    if (c.req.method === 'OPTIONS') {
      c.header('Vary', 'Origin');
      if (!origin || !originAllowed) {
        return c.body(null, 403);
      }
      c.header('Access-Control-Allow-Origin', origin);
      c.header('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
      c.header(
        'Access-Control-Allow-Headers',
        'Content-Type,Authorization,X-Setup-Token',
      );
      c.header('Access-Control-Max-Age', '86400');
      return c.body(null, 204);
    }

    await next();

    c.header('Vary', 'Origin');
    if (origin && originAllowed) {
      c.header('Access-Control-Allow-Origin', origin);
    }
    const reqUrl = new URL(c.req.url);
    if (reqUrl.protocol === 'https:') {
      c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
    }
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
    c.header('Cache-Control', 'no-store');
  });

  // 3. Resolve KV & Storage per request
  app.use('/api/*', async (c, next) => {
    const kv = options.kvFactory ? options.kvFactory(c.env) : c.env.HUGO_PASS_KV;
    const storage = options.storageFactory
      ? options.storageFactory(c.env, kv)
      : defaultStorageFactory(c.env, kv, c.get('keyring'));
    c.set('kv', kv);
    c.set('storage', storage);
    await next();
  });

  async function logAudit(
    storage: VaultStorageAdapter,
    entry: Omit<AuditLogEntry, 'timestamp'>,
  ): Promise<void> {
    await storage.appendAuditLog({
      timestamp: new Date().toISOString(),
      ...entry,
    });
  }

  async function requireAuth(
    c: Context<{
      Bindings: WorkerEnv;
      Variables: {
        auth: AuthContextVars;
        kv: KVStore;
        storage: VaultStorageAdapter;
        keyring: ServerKeyring;
      };
    }>,
    next: () => Promise<void>,
  ) {
    const authHeader = c.req.header('Authorization');
    if (!authHeader?.startsWith('Bearer ')) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Missing bearer token' }, 401);
    }
    const token = authHeader.slice('Bearer '.length).trim();
    const claims = await verifyJwt(token, c.env.JWT_SECRET, 'access');
    if (!claims || !claims.deviceId) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid or expired token' }, 401);
    }

    const kv = c.get('kv');
    const storage = c.get('storage');
    const rawSession = await kv.get(`device:${claims.deviceId}`);
    if (!rawSession) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Session expired or revoked' }, 401);
    }
    const session = JSON.parse(rawSession) as DeviceSessionRecord;
    if (
      session.revoked ||
      session.vaultId !== claims.sub ||
      Date.now() >= session.expiresAt
    ) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Device session revoked' }, 401);
    }

    const authRecord = await storage.getAuthRecord();
    if (!authRecord || session.authGeneration !== authRecord.authGeneration) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Session invalidated' }, 401);
    }

    c.set('auth', {
      vaultId: claims.sub,
      deviceId: claims.deviceId,
      deviceName: session.deviceName,
      authGeneration: authRecord.authGeneration,
    });
    await next();
  }

  app.get('/health', (c) => {
    return c.json({ ok: true, service: 'hugo-pass-worker' });
  });

  // 1. Initialize single-user personal vault
  app.post('/api/v1/setup', enforceBodyLimit(BODY_LIMITS.SETUP), async (c) => {
    const setupToken = c.req.header('X-Setup-Token') ?? '';
    if (
      !c.env.SETUP_TOKEN ||
      !constantTimeEqualStrings(setupToken, c.env.SETUP_TOKEN)
    ) {
      return c.json({ error: 'FORBIDDEN', message: 'Invalid setup token' }, 403);
    }

    const rawBody = await readBoundedJson(c, BODY_LIMITS.SETUP);
    const parsed = SetupVaultRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: 'BAD_REQUEST', message: 'Validation failed', issues: parsed.error.issues },
        400,
      );
    }

    const storage = c.get('storage');
    const kv = c.get('kv');
    const keyring = c.get('keyring');
    await storage.ensureSchema();

    const existing = await storage.getVaultMeta();
    if (existing) {
      return c.json(
        { error: 'ALREADY_INITIALIZED', message: 'Vault has already been initialized' },
        409,
      );
    }

    const data = parsed.data;
    const now = Date.now();
    const serverSalt = generateServerSalt();
    const serverAuthHash = await hashClientAuthProof(data.clientAuthProof, serverSalt);
    const encryptedTotpSecret = await encryptServerSecret(
      keyring,
      data.totpSecret.toUpperCase().replace(/[\s=-]+/g, ''),
      totpAad(data.vaultId),
      'totp',
    );
    const recoveryCodeHashes = data.recoveryCodes.map((code) =>
      hashRecoveryCode(code, data.vaultId),
    );

    const vaultMeta: VaultMeta = {
      vaultId: data.vaultId,
      email: data.email.trim().toLowerCase(),
      kdfParams: data.kdfParams,
      kdfSalt: data.kdfSalt,
      encryptedVaultKey: data.encryptedVaultKey,
      vaultRevision: 0,
      updatedAt: now,
    };

    const authRecord: ServerAuthRecord = {
      serverSalt,
      serverAuthHash,
      encryptedTotpSecret,
      recoveryCodeHashes,
      authGeneration: 1,
      updatedAt: now,
    };

    await storage.saveVaultMeta(vaultMeta);
    await storage.saveAuthRecord(authRecord);
    await writeCheckpoint(kv, vaultMeta, authRecord.authGeneration, []);

    await logAudit(storage, {
      event: 'VAULT_SETUP',
      deviceId: 'setup',
      deviceName: 'setup-client',
      ipHash: await getClientIpHash(c),
      status: 'SUCCESS',
    });

    return c.json(
      {
        vaultId: vaultMeta.vaultId,
        email: vaultMeta.email,
        vaultRevision: vaultMeta.vaultRevision,
        createdAt: now,
      },
      201,
    );
  });

  // 2. Fetch KDF params before computing Argon2id on client
  app.post('/api/v1/auth/params', enforceBodyLimit(BODY_LIMITS.AUTH), async (c) => {
    const kv = c.get('kv');
    const ipHash = await getClientIpHash(c);
    const rl = await consumeRateLimitBucket(kv, `rl:params:${ipHash}`, 60, RATE_LIMIT_WINDOW_SEC);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json({ error: 'RATE_LIMITED', message: 'Too many requests' }, 429);
    }

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH);
    const parsed = AuthParamsRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid email' }, 400);
    }

    const storage = c.get('storage');
    const meta = await storage.getVaultMeta();
    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    if (!meta || meta.email !== normalizedEmail) {
      return c.json({ error: 'NOT_FOUND', message: 'Vault not found' }, 404);
    }

    return c.json({
      vaultId: meta.vaultId,
      kdfParams: meta.kdfParams,
      kdfSalt: meta.kdfSalt,
    });
  });

  // 3. Step 1 Login: Verify clientAuthProof -> return short-lived MFA challenge
  app.post('/api/v1/auth/login', enforceBodyLimit(BODY_LIMITS.AUTH), async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');
    const ipHash = await getClientIpHash(c);

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH);
    const parsed = LoginRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'BAD_REQUEST', message: 'Validation failed' }, 400);
    }
    const email = parsed.data.email.trim().toLowerCase();
    const buckets = await makeRateBuckets('login', ipHash, email);

    const rl = await checkRateLimitBuckets(kv, buckets);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json(
        {
          error: 'RATE_LIMITED',
          message: 'Too many failed login attempts. Try again later.',
          retryAfterSeconds: rl.retryAfterSeconds,
        },
        429,
      );
    }

    const meta = await storage.getVaultMeta();
    const authRecord = await storage.getAuthRecord();
    if (!meta || !authRecord || meta.email !== email) {
      await recordRateLimitFailureBuckets(kv, buckets);
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid credentials' }, 401);
    }

    const cpCheck = await verifyCheckpoint(kv, meta, authRecord);
    if (!cpCheck.ok) {
      await logAudit(storage, {
        event: 'ROLLBACK_DETECTED',
        deviceId: 'login',
        deviceName: 'login',
        ipHash,
        status: 'ALERT',
        detail: cpCheck.reason,
      });
      return c.json({ error: 'ROLLBACK_DETECTED', message: 'Vault rollback detected' }, 409);
    }

    const ok = await verifyClientAuthProof(
      parsed.data.clientAuthProof,
      authRecord.serverSalt,
      authRecord.serverAuthHash,
    );

    if (!ok) {
      await recordRateLimitFailureBuckets(kv, buckets);
      await logAudit(storage, {
        event: 'LOGIN_PASSWORD_FAIL',
        deviceId: 'unknown',
        deviceName: 'unknown',
        ipHash,
        status: 'FAILURE',
      });
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid credentials' }, 401);
    }

    await resetRateLimitBucketsOnSuccess(kv, buckets);
    const { token: mfaChallengeToken, exp } = await signJwt(
      {
        sub: meta.vaultId,
        typ: 'mfa',
        jti: generateRandomToken(16),
      },
      c.env.JWT_SECRET,
      MFA_CHALLENGE_TTL_SEC,
    );

    await logAudit(storage, {
      event: 'LOGIN_PASSWORD_OK',
      deviceId: 'pending-2fa',
      deviceName: 'pending-2fa',
      ipHash,
      status: 'SUCCESS',
    });

    return c.json({
      mfaRequired: true as const,
      mfaChallengeToken,
      expiresAt: exp * 1000,
    });
  });

  // 4. Step 2 Login: Verify 2FA (TOTP with atomic anti-replay OR single-use Recovery Code)
  app.post('/api/v1/auth/verify-2fa', enforceBodyLimit(BODY_LIMITS.AUTH), async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');
    const keyring = c.get('keyring');
    const ipHash = await getClientIpHash(c);

    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH);
    const parsed = Verify2FARequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: 'BAD_REQUEST', message: 'Validation failed', issues: parsed.error.issues },
        400,
      );
    }

    const { mfaChallengeToken, totpCode, recoveryCode, deviceName, devicePlatform } =
      parsed.data;

    const claims = await verifyJwt(mfaChallengeToken, c.env.JWT_SECRET, 'mfa');
    if (!claims) {
      return c.json(
        { error: 'UNAUTHORIZED', message: 'Invalid or expired MFA challenge' },
        401,
      );
    }

    const buckets = await makeRateBuckets('2fa', ipHash, claims.sub);
    const rl = await checkRateLimitBuckets(kv, buckets);
    if (!rl.allowed) {
      c.header('Retry-After', String(rl.retryAfterSeconds));
      return c.json(
        {
          error: 'RATE_LIMITED',
          message: 'Too many failed 2FA attempts. Try again later.',
          retryAfterSeconds: rl.retryAfterSeconds,
        },
        429,
      );
    }

    const challengeUsedKey = `mfa:used:${claims.jti}`;
    if (await kv.get(challengeUsedKey)) {
      return c.json(
        { error: 'UNAUTHORIZED', message: 'MFA challenge has already been used' },
        401,
      );
    }

    const meta = await storage.getVaultMeta();
    const authRecord = await storage.getAuthRecord();
    if (!meta || !authRecord || meta.vaultId !== claims.sub) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Vault state mismatch' }, 401);
    }

    const cpCheck = await verifyCheckpoint(kv, meta, authRecord);
    if (!cpCheck.ok) {
      await logAudit(storage, {
        event: 'ROLLBACK_DETECTED',
        deviceId: 'pending-2fa',
        deviceName,
        ipHash,
        status: 'ALERT',
        detail: cpCheck.reason,
      });
      return c.json({ error: 'ROLLBACK_DETECTED', message: 'Vault rollback detected' }, 409);
    }

    let remainingRecoveryCodes: number | undefined;
    let usedRecovery = false;

    if (totpCode) {
      const totpSecret = await decryptServerSecret(
        keyring,
        authRecord.encryptedTotpSecret,
        totpAad(meta.vaultId),
        'totp',
      );
      const verification = verifyTotpCode(totpSecret, totpCode, { window: 1 });
      if (!verification.valid || verification.matchedCounter === undefined) {
        await recordRateLimitFailureBuckets(kv, buckets);
        await logAudit(storage, {
          event: 'LOGIN_2FA_FAIL',
          deviceId: 'pending-2fa',
          deviceName,
          ipHash,
          status: 'FAILURE',
          detail: 'invalid_totp',
        });
        return c.json({ error: 'UNAUTHORIZED', message: 'Invalid 2FA code' }, 401);
      }

      const replayKey = `totp:used:${meta.vaultId}:${verification.matchedCounter}`;
      const replayAccepted = kv.putIfAbsent
        ? await kv.putIfAbsent(replayKey, '1', { expirationTtl: 120 })
        : (await kv.get(replayKey))
          ? false
          : (await kv.put(replayKey, '1', { expirationTtl: 120 }), true);

      if (!replayAccepted) {
        await recordRateLimitFailureBuckets(kv, buckets);
        await logAudit(storage, {
          event: 'LOGIN_2FA_FAIL',
          deviceId: 'pending-2fa',
          deviceName,
          ipHash,
          status: 'FAILURE',
          detail: 'totp_replay',
        });
        return c.json(
          { error: 'UNAUTHORIZED', message: 'TOTP code already used. Wait for next code.' },
          401,
        );
      }
    } else if (recoveryCode) {
      const candidateHash = hashRecoveryCode(recoveryCode, meta.vaultId);
      const matchIndex = authRecord.recoveryCodeHashes.findIndex((h) =>
        constantTimeEqualStrings(h, candidateHash),
      );
      if (matchIndex === -1) {
        await recordRateLimitFailureBuckets(kv, buckets);
        await logAudit(storage, {
          event: 'LOGIN_2FA_FAIL',
          deviceId: 'pending-2fa',
          deviceName,
          ipHash,
          status: 'FAILURE',
          detail: 'invalid_recovery_code',
        });
        return c.json({ error: 'UNAUTHORIZED', message: 'Invalid recovery code' }, 401);
      }

      const updatedHashes = authRecord.recoveryCodeHashes.filter(
        (_, idx) => idx !== matchIndex,
      );
      await storage.saveAuthRecord({
        ...authRecord,
        recoveryCodeHashes: updatedHashes,
        updatedAt: Date.now(),
      });
      remainingRecoveryCodes = updatedHashes.length;
      usedRecovery = true;
    }

    const challengeClaimed = kv.putIfAbsent
      ? await kv.putIfAbsent(challengeUsedKey, '1', { expirationTtl: MFA_CHALLENGE_TTL_SEC })
      : (await kv.put(challengeUsedKey, '1', { expirationTtl: MFA_CHALLENGE_TTL_SEC }), true);
    if (!challengeClaimed) {
      return c.json(
        { error: 'UNAUTHORIZED', message: 'MFA challenge has already been used' },
        401,
      );
    }

    await resetRateLimitBucketsOnSuccess(kv, buckets);

    const deviceId = `dev_${generateRandomToken(12)}`;
    const refreshToken = generateRandomToken(32);
    const refreshTokenHash = await sha256Base64Url(refreshToken);
    const nowMs = Date.now();

    const session: DeviceSessionRecord = {
      deviceId,
      vaultId: meta.vaultId,
      deviceName,
      devicePlatform,
      authGeneration: authRecord.authGeneration,
      refreshTokenHash,
      createdAt: nowMs,
      lastUsedAt: nowMs,
      expiresAt: nowMs + DEVICE_SESSION_TTL_SEC * 1000,
      revoked: false,
    };

    await kv.put(`device:${deviceId}`, JSON.stringify(session), {
      expirationTtl: DEVICE_SESSION_TTL_SEC,
    });

    const { token: accessToken } = await signJwt(
      {
        sub: meta.vaultId,
        typ: 'access',
        deviceId,
        authGeneration: authRecord.authGeneration,
        jti: generateRandomToken(16),
      },
      c.env.JWT_SECRET,
      ACCESS_TOKEN_TTL_SEC,
    );

    await logAudit(storage, {
      event: usedRecovery ? 'LOGIN_RECOVERY_OK' : 'LOGIN_2FA_OK',
      deviceId,
      deviceName,
      ipHash,
      status: 'SUCCESS',
    });

    return c.json({
      accessToken,
      refreshToken,
      deviceId,
      expiresIn: ACCESS_TOKEN_TTL_SEC,
      vaultMeta: meta,
      ...(remainingRecoveryCodes !== undefined ? { remainingRecoveryCodes } : {}),
    });
  });

  // 5. Atomic Rotating Refresh Token (with authGeneration check & reuse detection)
  app.post('/api/v1/auth/refresh', enforceBodyLimit(BODY_LIMITS.AUTH), async (c) => {
    const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH);
    const parsed = RefreshTokenRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'BAD_REQUEST', message: 'Validation failed' }, 400);
    }

    const kv = c.get('kv');
    const storage = c.get('storage');
    const ipHash = await getClientIpHash(c);
    const { deviceId, refreshToken } = parsed.data;
    const rawSession = await kv.get(`device:${deviceId}`);
    if (!rawSession) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Unknown device session' }, 401);
    }
    const session = JSON.parse(rawSession) as DeviceSessionRecord;
    if (session.revoked || Date.now() >= session.expiresAt) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Device session revoked' }, 401);
    }

    const incomingHash = await sha256Base64Url(refreshToken);
    if (
      session.previousRefreshTokenHash &&
      constantTimeEqualStrings(incomingHash, session.previousRefreshTokenHash)
    ) {
      session.revoked = true;
      await kv.put(`device:${deviceId}`, JSON.stringify(session), {
        expirationTtl: DEVICE_SESSION_TTL_SEC,
      });
      await logAudit(storage, {
        event: 'TOKEN_REFRESH_REUSE_DETECTED',
        deviceId,
        deviceName: session.deviceName,
        ipHash,
        status: 'ALERT',
      });
      return c.json(
        { error: 'UNAUTHORIZED', message: 'Session revoked due to token reuse' },
        401,
      );
    }

    if (!constantTimeEqualStrings(incomingHash, session.refreshTokenHash)) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid refresh token' }, 401);
    }

    const meta = await storage.getVaultMeta();
    const authRecord = await storage.getAuthRecord();
    if (!meta || !authRecord || meta.vaultId !== session.vaultId) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Vault missing' }, 401);
    }

    if (session.authGeneration !== authRecord.authGeneration) {
      session.revoked = true;
      await kv.put(`device:${deviceId}`, JSON.stringify(session), {
        expirationTtl: DEVICE_SESSION_TTL_SEC,
      });
      await logAudit(storage, {
        event: 'SESSION_REVOKED',
        deviceId,
        deviceName: session.deviceName,
        ipHash,
        status: 'ALERT',
        detail: 'auth_generation_mismatch',
      });
      return c.json({ error: 'UNAUTHORIZED', message: 'Session invalidated' }, 401);
    }

    const nextRefreshToken = generateRandomToken(32);
    const nextRefreshHash = await sha256Base64Url(nextRefreshToken);
    const nowMs = Date.now();
    const updatedSession: DeviceSessionRecord = {
      ...session,
      previousRefreshTokenHash: session.refreshTokenHash,
      refreshTokenHash: nextRefreshHash,
      lastUsedAt: nowMs,
      expiresAt: nowMs + DEVICE_SESSION_TTL_SEC * 1000,
    };

    const casOk = kv.compareAndSwap
      ? await kv.compareAndSwap(
          `device:${deviceId}`,
          rawSession,
          JSON.stringify(updatedSession),
          { expirationTtl: DEVICE_SESSION_TTL_SEC },
        )
      : (await kv.put(`device:${deviceId}`, JSON.stringify(updatedSession), {
          expirationTtl: DEVICE_SESSION_TTL_SEC,
        }),
        true);

    if (!casOk) {
      const latestRaw = await kv.get(`device:${deviceId}`);
      if (latestRaw) {
        const latest = JSON.parse(latestRaw) as DeviceSessionRecord;
        latest.revoked = true;
        await kv.put(`device:${deviceId}`, JSON.stringify(latest), {
          expirationTtl: DEVICE_SESSION_TTL_SEC,
        });
      }
      await logAudit(storage, {
        event: 'TOKEN_REFRESH_REUSE_DETECTED',
        deviceId,
        deviceName: session.deviceName,
        ipHash,
        status: 'ALERT',
        detail: 'concurrent_refresh',
      });
      return c.json(
        { error: 'UNAUTHORIZED', message: 'Concurrent refresh detected; session revoked' },
        401,
      );
    }

    const { token: accessToken } = await signJwt(
      {
        sub: meta.vaultId,
        typ: 'access',
        deviceId,
        authGeneration: authRecord.authGeneration,
        jti: generateRandomToken(16),
      },
      c.env.JWT_SECRET,
      ACCESS_TOKEN_TTL_SEC,
    );

    return c.json({
      accessToken,
      refreshToken: nextRefreshToken,
      deviceId,
      expiresIn: ACCESS_TOKEN_TTL_SEC,
    });
  });

  // 6. Logout current device
  app.post('/api/v1/auth/logout', requireAuth, async (c) => {
    const auth = c.get('auth');
    const kv = c.get('kv');
    const storage = c.get('storage');
    await kv.delete(`device:${auth.deviceId}`);
    await logAudit(storage, {
      event: 'DEVICE_REVOKED',
      deviceId: auth.deviceId,
      deviceName: auth.deviceName,
      ipHash: await getClientIpHash(c),
      status: 'SUCCESS',
      detail: 'self_logout',
    });
    return c.json({ ok: true });
  });

  // 7. List active device sessions (strictly scoped by vaultId)
  app.get('/api/v1/auth/devices', requireAuth, async (c) => {
    const auth = c.get('auth');
    const kv = c.get('kv');
    if (!kv.list) {
      return c.json({ devices: [] });
    }
    const listed = await kv.list({ prefix: 'device:' });
    const devices: DeviceSessionInfo[] = [];
    const now = Date.now();
    for (const key of listed.keys) {
      const raw = await kv.get(key.name);
      if (!raw) continue;
      const session = JSON.parse(raw) as DeviceSessionRecord;
      if (session.revoked || session.vaultId !== auth.vaultId || now >= session.expiresAt) {
        continue;
      }
      devices.push({
        deviceId: session.deviceId,
        deviceName: session.deviceName,
        devicePlatform: session.devicePlatform,
        createdAt: session.createdAt,
        lastUsedAt: session.lastUsedAt,
        current: session.deviceId === auth.deviceId,
      });
    }
    return c.json({ devices });
  });

  // 8. Remote revoke device (strictly scoped by vaultId)
  app.delete('/api/v1/auth/devices/:deviceId', requireAuth, async (c) => {
    const auth = c.get('auth');
    const kv = c.get('kv');
    const storage = c.get('storage');
    const targetId = c.req.param('deviceId');
    if (!targetId) {
      return c.json({ error: 'BAD_REQUEST', message: 'Missing deviceId' }, 400);
    }
    const raw = await kv.get(`device:${targetId}`);
    if (!raw) {
      return c.json({ error: 'NOT_FOUND', message: 'Device not found' }, 404);
    }
    const session = JSON.parse(raw) as DeviceSessionRecord;
    if (session.vaultId !== auth.vaultId) {
      return c.json({ error: 'NOT_FOUND', message: 'Device not found' }, 404);
    }
    session.revoked = true;
    await kv.put(`device:${targetId}`, JSON.stringify(session), {
      expirationTtl: DEVICE_SESSION_TTL_SEC,
    });
    await logAudit(storage, {
      event: 'DEVICE_REVOKED',
      deviceId: targetId,
      deviceName: session.deviceName,
      ipHash: await getClientIpHash(c),
      status: 'SUCCESS',
      detail: `revoked_by:${auth.deviceId}`,
    });
    return c.json({ ok: true, revokedDeviceId: targetId });
  });

  // 9. Rotate Master Password / Secret Key (bumps authGeneration + rotates current token + revokes others)
  app.post(
    '/api/v1/auth/rotate-master',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.AUTH),
    async (c) => {
      const auth = c.get('auth');
      const kv = c.get('kv');
      const storage = c.get('storage');
      const keyring = c.get('keyring');
      const ipHash = await getClientIpHash(c);

      const rawBody = await readBoundedJson(c, BODY_LIMITS.AUTH);
      const parsed = RotateMasterRequestSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(
          { error: 'BAD_REQUEST', message: 'Validation failed', issues: parsed.error.issues },
          400,
        );
      }

      const meta = await storage.getVaultMeta();
      const authRecord = await storage.getAuthRecord();
      if (!meta || !authRecord || meta.vaultId !== auth.vaultId) {
        return c.json({ error: 'NOT_FOUND', message: 'Vault not found' }, 404);
      }

      const items = await storage.listItems();
      const cpCheck = await verifyCheckpoint(kv, meta, authRecord, items);
      if (!cpCheck.ok) {
        await logAudit(storage, {
          event: 'ROLLBACK_DETECTED',
          deviceId: auth.deviceId,
          deviceName: auth.deviceName,
          ipHash,
          status: 'ALERT',
          detail: cpCheck.reason,
        });
        return c.json({ error: 'ROLLBACK_DETECTED', message: 'Vault rollback detected' }, 409);
      }

      const proofOk = await verifyClientAuthProof(
        parsed.data.currentClientAuthProof,
        authRecord.serverSalt,
        authRecord.serverAuthHash,
      );
      if (!proofOk) {
        return c.json({ error: 'UNAUTHORIZED', message: 'Invalid current credentials' }, 401);
      }

      const totpSecret = await decryptServerSecret(
        keyring,
        authRecord.encryptedTotpSecret,
        totpAad(meta.vaultId),
        'totp',
      );
      const totpCheck = verifyTotpCode(totpSecret, parsed.data.totpCode, { window: 1 });
      if (!totpCheck.valid || totpCheck.matchedCounter === undefined) {
        return c.json({ error: 'UNAUTHORIZED', message: 'Invalid 2FA code' }, 401);
      }
      const replayKey = `totp:used:${meta.vaultId}:${totpCheck.matchedCounter}`;
      const replayOk = kv.putIfAbsent
        ? await kv.putIfAbsent(replayKey, '1', { expirationTtl: 120 })
        : (await kv.get(replayKey))
          ? false
          : (await kv.put(replayKey, '1', { expirationTtl: 120 }), true);
      if (!replayOk) {
        return c.json({ error: 'UNAUTHORIZED', message: 'TOTP code already used' }, 401);
      }

      const now = Date.now();
      const newServerSalt = generateServerSalt();
      const newServerAuthHash = await hashClientAuthProof(
        parsed.data.newClientAuthProof,
        newServerSalt,
      );
      const nextGeneration = authRecord.authGeneration + 1;

      const updatedMeta: VaultMeta = {
        ...meta,
        kdfParams: parsed.data.newKdfParams,
        kdfSalt: parsed.data.newKdfSalt,
        encryptedVaultKey: parsed.data.newEncryptedVaultKey,
        vaultRevision: meta.vaultRevision + 1,
        updatedAt: now,
      };
      const updatedAuth: ServerAuthRecord = {
        ...authRecord,
        serverSalt: newServerSalt,
        serverAuthHash: newServerAuthHash,
        authGeneration: nextGeneration,
        updatedAt: now,
      };

      await storage.saveVaultMeta(updatedMeta);
      await storage.saveAuthRecord(updatedAuth);
      await writeCheckpoint(kv, updatedMeta, nextGeneration, items);

      // Default to revoking all other devices unless explicitly opted out
      const shouldRevokeOthers = parsed.data.revokeOtherDevices ?? true;
      let revokedDevices = 0;
      if (shouldRevokeOthers && kv.list) {
        const listed = await kv.list({ prefix: 'device:' });
        for (const key of listed.keys) {
          if (key.name === `device:${auth.deviceId}`) continue;
          const raw = await kv.get(key.name);
          if (!raw) continue;
          const sess = JSON.parse(raw) as DeviceSessionRecord;
          if (!sess.revoked && sess.vaultId === auth.vaultId) {
            sess.revoked = true;
            await kv.put(key.name, JSON.stringify(sess), {
              expirationTtl: DEVICE_SESSION_TTL_SEC,
            });
            revokedDevices += 1;
          }
        }
      }

      // Rotate current device's refresh token & authGeneration so pre-rotation tokens fail
      const rawCurrent = await kv.get(`device:${auth.deviceId}`);
      let rotatedAccessToken: string | undefined;
      let rotatedRefreshToken: string | undefined;
      if (rawCurrent) {
        const currSess = JSON.parse(rawCurrent) as DeviceSessionRecord;
        rotatedRefreshToken = generateRandomToken(32);
        const nextHash = await sha256Base64Url(rotatedRefreshToken);
        await kv.put(
          `device:${auth.deviceId}`,
          JSON.stringify({
            ...currSess,
            authGeneration: nextGeneration,
            previousRefreshTokenHash: currSess.refreshTokenHash,
            refreshTokenHash: nextHash,
            lastUsedAt: now,
            expiresAt: now + DEVICE_SESSION_TTL_SEC * 1000,
          } satisfies DeviceSessionRecord),
          { expirationTtl: DEVICE_SESSION_TTL_SEC },
        );
        rotatedAccessToken = (
          await signJwt(
            {
              sub: meta.vaultId,
              typ: 'access',
              deviceId: auth.deviceId,
              authGeneration: nextGeneration,
              jti: generateRandomToken(16),
            },
            c.env.JWT_SECRET,
            ACCESS_TOKEN_TTL_SEC,
          )
        ).token;
      }

      await logAudit(storage, {
        event: 'MASTER_ROTATED',
        deviceId: auth.deviceId,
        deviceName: auth.deviceName,
        ipHash,
        status: 'SUCCESS',
        detail: `revoked:${revokedDevices},gen:${nextGeneration}`,
      });

      return c.json({
        vaultMeta: updatedMeta,
        revokedDevices,
        ...(rotatedAccessToken && rotatedRefreshToken
          ? { accessToken: rotatedAccessToken, refreshToken: rotatedRefreshToken }
          : {}),
      });
    },
  );

  // 10. Fast KV-backed Vault Revision check
  app.get('/api/v1/vault/revision', requireAuth, async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');
    const auth = c.get('auth');

    const meta = await storage.getVaultMeta();
    const authRecord = await storage.getAuthRecord();
    if (!meta || !authRecord) {
      return c.json({ error: 'NOT_FOUND', message: 'Vault not initialized' }, 404);
    }

    const cpCheck = await verifyCheckpoint(kv, meta, authRecord);
    if (!cpCheck.ok) {
      await logAudit(storage, {
        event: 'ROLLBACK_DETECTED',
        deviceId: auth.deviceId,
        deviceName: auth.deviceName,
        ipHash: await getClientIpHash(c),
        status: 'ALERT',
        detail: cpCheck.reason,
      });
      return c.json({ error: 'ROLLBACK_DETECTED', message: 'Vault rollback detected' }, 409);
    }

    const payload = { vaultRevision: meta.vaultRevision, updatedAt: meta.updatedAt };
    await kv.put('vault:revision', JSON.stringify(payload));
    return c.json(payload);
  });

  // 11. Pull encrypted vault items (verifies anti-rollback checkpoint)
  app.get('/api/v1/vault/sync', requireAuth, async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');
    const auth = c.get('auth');
    const meta = await storage.getVaultMeta();
    const authRecord = await storage.getAuthRecord();
    if (!meta || !authRecord) {
      return c.json({ error: 'NOT_FOUND', message: 'Vault not initialized' }, 404);
    }

    let items = await storage.listItems();
    const cpCheck = await verifyCheckpoint(kv, meta, authRecord, items);
    if (!cpCheck.ok) {
      await logAudit(storage, {
        event: 'ROLLBACK_DETECTED',
        deviceId: auth.deviceId,
        deviceName: auth.deviceName,
        ipHash: await getClientIpHash(c),
        status: 'ALERT',
        detail: cpCheck.reason,
      });
      return c.json({ error: 'ROLLBACK_DETECTED', message: 'Vault rollback detected' }, 409);
    }

    const sinceRaw = c.req.query('sinceUpdatedAt');
    const since = sinceRaw ? Number(sinceRaw) : undefined;
    if (since !== undefined && Number.isFinite(since)) {
      items = items.filter((item) => item.updatedAt > since);
    }

    return c.json({
      vaultMeta: meta,
      items,
    });
  });

  // 12. Push encrypted items with optimistic locking + checkpoint update
  app.post(
    '/api/v1/vault/items',
    requireAuth,
    enforceBodyLimit(BODY_LIMITS.SYNC_PUSH),
    async (c) => {
      const auth = c.get('auth');
      const kv = c.get('kv');
      const storage = c.get('storage');
      const ipHash = await getClientIpHash(c);

      const rawBody = await readBoundedJson(c, BODY_LIMITS.SYNC_PUSH);
      const parsed = SyncPushRequestSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json(
          { error: 'BAD_REQUEST', message: 'Validation failed', issues: parsed.error.issues },
          400,
        );
      }

      const meta = await storage.getVaultMeta();
      const authRecord = await storage.getAuthRecord();
      if (!meta || !authRecord) {
        return c.json({ error: 'NOT_FOUND', message: 'Vault not initialized' }, 404);
      }

      const existingItems = await storage.listItems();
      const cpCheck = await verifyCheckpoint(kv, meta, authRecord, existingItems);
      if (!cpCheck.ok) {
        await logAudit(storage, {
          event: 'ROLLBACK_DETECTED',
          deviceId: auth.deviceId,
          deviceName: auth.deviceName,
          ipHash,
          status: 'ALERT',
          detail: cpCheck.reason,
        });
        return c.json({ error: 'ROLLBACK_DETECTED', message: 'Vault rollback detected' }, 409);
      }

      const itemMap = new Map<string, EncryptedVaultItem>();
      for (const item of existingItems) {
        itemMap.set(item.itemId, item);
      }

      const conflicts: SyncConflictItem[] = [];
      const seenIds = new Set<string>();

      for (const mutation of parsed.data.mutations) {
        if (seenIds.has(mutation.itemId)) {
          return c.json(
            { error: 'BAD_REQUEST', message: `Duplicate itemId in batch: ${mutation.itemId}` },
            400,
          );
        }
        seenIds.add(mutation.itemId);

        const serverItem = itemMap.get(mutation.itemId) ?? null;
        const currentVersion = serverItem ? serverItem.version : 0;
        if (mutation.expectedVersion !== currentVersion) {
          conflicts.push({
            itemId: mutation.itemId,
            expectedVersion: mutation.expectedVersion,
            serverItem,
          });
        }
      }

      if (conflicts.length > 0) {
        return c.json({ error: 'CONFLICT' as const, conflicts }, 409);
      }

      const updatedItems: EncryptedVaultItem[] = parsed.data.mutations.map((m) => ({
        itemId: m.itemId,
        version: m.expectedVersion + 1,
        updatedAt: m.updatedAt,
        deleted: m.deleted,
        ciphertext: m.ciphertext,
      }));

      await storage.upsertItems(updatedItems);
      for (const item of updatedItems) {
        itemMap.set(item.itemId, item);
      }

      const now = Date.now();
      const nextRevision = meta.vaultRevision + 1;
      const nextMeta: VaultMeta = {
        ...meta,
        vaultRevision: nextRevision,
        updatedAt: now,
      };
      await storage.saveVaultMeta(nextMeta);
      await writeCheckpoint(
        kv,
        nextMeta,
        authRecord.authGeneration,
        Array.from(itemMap.values()),
      );

      await logAudit(storage, {
        event: 'VAULT_SYNC_PUSH',
        deviceId: auth.deviceId,
        deviceName: auth.deviceName,
        ipHash,
        status: 'SUCCESS',
        detail: `items:${updatedItems.length}`,
      });

      return c.json({
        vaultRevision: nextRevision,
        updatedItems,
      });
    },
  );

  // 13. Audit logs
  app.get('/api/v1/audit', requireAuth, async (c) => {
    const storage = c.get('storage');
    const limitParam = Number(c.req.query('limit') ?? '50');
    const limit = Number.isFinite(limitParam)
      ? Math.min(200, Math.max(1, Math.floor(limitParam)))
      : 50;
    const entries = await storage.listAuditLogs(limit);
    return c.json({ entries });
  });

  return app;
}
