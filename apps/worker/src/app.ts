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
} from '@hugo-pass/shared-types';
import { signJwt, verifyJwt } from './security/jwt.js';
import {
  checkRateLimit,
  recordRateLimitFailure,
  resetRateLimit,
} from './security/rate-limit.js';
import {
  decryptServerSecret,
  encryptServerSecret,
  generateRandomToken,
  generateServerSalt,
  hashClientAuthProof,
  sha256Base64Url,
  sha256Hex,
  verifyClientAuthProof,
} from './security/server-crypto.js';
import { GoogleSheetsStorageAdapter } from './storage/google-sheets.js';
import { MemoryStorageAdapter } from './storage/memory.js';
import type {
  DeviceSessionRecord,
  KVStore,
  VaultStorageAdapter,
  WorkerEnv,
} from './types.js';

const ACCESS_TOKEN_TTL_SEC = 15 * 60; // 15 minutes
const MFA_CHALLENGE_TTL_SEC = 3 * 60; // 3 minutes
const DEVICE_SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days
const MAX_LOGIN_ATTEMPTS = 5;
const RATE_LIMIT_WINDOW_SEC = 15 * 60; // 15 minutes

export interface CreateAppOptions {
  storageFactory?: (env: WorkerEnv, kv: KVStore) => VaultStorageAdapter;
  kvFactory?: (env: WorkerEnv) => KVStore;
}

interface AuthContextVars {
  vaultId: string;
  deviceId: string;
  deviceName: string;
}

function defaultStorageFactory(env: WorkerEnv, kv: KVStore): VaultStorageAdapter {
  if (env.STORAGE_MODE === 'memory') {
    return new MemoryStorageAdapter();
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
  });
}

function isOriginAllowed(origin: string, allowedCsv: string | undefined): boolean {
  if (!allowedCsv) return false;
  const patterns = allowedCsv
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  for (const pattern of patterns) {
    if (pattern === '*') return true;
    if (pattern.endsWith('*')) {
      const prefix = pattern.slice(0, -1);
      if (origin.startsWith(prefix)) return true;
    } else if (origin === pattern) {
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

export function createApp(options: CreateAppOptions = {}) {
  const app = new Hono<{
    Bindings: WorkerEnv;
    Variables: {
      auth: AuthContextVars;
      kv: KVStore;
      storage: VaultStorageAdapter;
    };
  }>();

  // Security headers & CORS
  app.use('*', async (c, next) => {
    const origin = c.req.header('Origin');
    const allowedOrigins = c.env?.ALLOWED_ORIGINS;
    const originAllowed = origin ? isOriginAllowed(origin, allowedOrigins) : false;

    if (c.req.method === 'OPTIONS') {
      if (origin && originAllowed) {
        c.header('Access-Control-Allow-Origin', origin);
        c.header('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
        c.header(
          'Access-Control-Allow-Headers',
          'Content-Type,Authorization,X-Setup-Token',
        );
        c.header('Access-Control-Max-Age', '86400');
        c.header('Vary', 'Origin');
      }
      return c.body(null, 204);
    }

    await next();

    if (origin && originAllowed) {
      c.header('Access-Control-Allow-Origin', origin);
      c.header('Vary', 'Origin');
    }
    c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
    c.header('Cache-Control', 'no-store');
  });

  // Resolve KV & Storage per request
  app.use('/api/*', async (c, next) => {
    const kv = options.kvFactory ? options.kvFactory(c.env) : c.env.HUGO_PASS_KV;
    const storage = options.storageFactory
      ? options.storageFactory(c.env, kv)
      : defaultStorageFactory(c.env, kv);
    c.set('kv', kv);
    c.set('storage', storage);
    await next();
  });

  async function requireAuth(c: Context<{
    Bindings: WorkerEnv;
    Variables: { auth: AuthContextVars; kv: KVStore; storage: VaultStorageAdapter };
  }>, next: () => Promise<void>) {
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
    const rawSession = await kv.get(`device:${claims.deviceId}`);
    if (!rawSession) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Session expired or revoked' }, 401);
    }
    const session = JSON.parse(rawSession) as DeviceSessionRecord;
    if (session.revoked) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Device session revoked' }, 401);
    }

    c.set('auth', {
      vaultId: claims.sub,
      deviceId: claims.deviceId,
      deviceName: session.deviceName,
    });
    await next();
  }

  async function logAudit(
    storage: VaultStorageAdapter,
    entry: Omit<AuditLogEntry, 'timestamp'>,
  ): Promise<void> {
    await storage.appendAuditLog({
      timestamp: new Date().toISOString(),
      ...entry,
    });
  }

  app.get('/health', (c) => {
    return c.json({ ok: true, service: 'hugo-pass-worker' });
  });

  // 1. Initialize single-user personal vault
  app.post('/api/v1/setup', async (c) => {
    const setupToken = c.req.header('X-Setup-Token') ?? '';
    if (
      !c.env.SETUP_TOKEN ||
      !constantTimeEqualStrings(setupToken, c.env.SETUP_TOKEN)
    ) {
      return c.json({ error: 'FORBIDDEN', message: 'Invalid setup token' }, 403);
    }

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }

    const parsed = SetupVaultRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: 'BAD_REQUEST', message: 'Validation failed', issues: parsed.error.issues },
        400,
      );
    }

    const storage = c.get('storage');
    const kv = c.get('kv');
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
      c.env.SERVER_ENC_KEY,
      data.totpSecret.toUpperCase().replace(/[\s=-]+/g, ''),
      totpAad(data.vaultId),
    );
    const recoveryCodeHashes = data.recoveryCodes.map((code) =>
      hashRecoveryCode(code, data.vaultId),
    );

    const vaultMeta = {
      vaultId: data.vaultId,
      email: data.email.trim().toLowerCase(),
      kdfParams: data.kdfParams,
      kdfSalt: data.kdfSalt,
      encryptedVaultKey: data.encryptedVaultKey,
      vaultRevision: 0,
      updatedAt: now,
    };

    await storage.saveVaultMeta(vaultMeta);
    await storage.saveAuthRecord({
      serverSalt,
      serverAuthHash,
      encryptedTotpSecret,
      recoveryCodeHashes,
      updatedAt: now,
    });

    await kv.put(
      'vault:revision',
      JSON.stringify({ vaultRevision: 0, updatedAt: now }),
    );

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
  app.post('/api/v1/auth/params', async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }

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
  app.post('/api/v1/auth/login', async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');
    const ipHash = await getClientIpHash(c);
    const rateKey = `rl:login:${ipHash}`;

    const rl = await checkRateLimit(kv, rateKey, MAX_LOGIN_ATTEMPTS);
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

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }
    const parsed = LoginRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'BAD_REQUEST', message: 'Validation failed' }, 400);
    }

    const meta = await storage.getVaultMeta();
    const authRecord = await storage.getAuthRecord();
    const email = parsed.data.email.trim().toLowerCase();

    if (!meta || !authRecord || meta.email !== email) {
      await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid credentials' }, 401);
    }

    const ok = await verifyClientAuthProof(
      parsed.data.clientAuthProof,
      authRecord.serverSalt,
      authRecord.serverAuthHash,
    );

    if (!ok) {
      await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
      await logAudit(storage, {
        event: 'LOGIN_PASSWORD_FAIL',
        deviceId: 'unknown',
        deviceName: 'unknown',
        ipHash,
        status: 'FAILURE',
      });
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid credentials' }, 401);
    }

    await resetRateLimit(kv, rateKey);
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

  // 4. Step 2 Login: Verify 2FA (TOTP with anti-replay OR single-use Recovery Code)
  app.post('/api/v1/auth/verify-2fa', async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');
    const ipHash = await getClientIpHash(c);
    const rateKey = `rl:2fa:${ipHash}`;

    const rl = await checkRateLimit(kv, rateKey, MAX_LOGIN_ATTEMPTS);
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

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }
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

    let remainingRecoveryCodes: number | undefined;
    let usedRecovery = false;

    if (totpCode) {
      const totpSecret = await decryptServerSecret(
        c.env.SERVER_ENC_KEY,
        authRecord.encryptedTotpSecret,
        totpAad(meta.vaultId),
      );
      const verification = verifyTotpCode(totpSecret, totpCode, { window: 1 });
      if (!verification.valid || verification.matchedCounter === undefined) {
        await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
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
      if (await kv.get(replayKey)) {
        await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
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
      await kv.put(replayKey, '1', { expirationTtl: 120 });
    } else if (recoveryCode) {
      const candidateHash = hashRecoveryCode(recoveryCode, meta.vaultId);
      const matchIndex = authRecord.recoveryCodeHashes.findIndex((h) =>
        constantTimeEqualStrings(h, candidateHash),
      );
      if (matchIndex === -1) {
        await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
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

    await kv.put(challengeUsedKey, '1', { expirationTtl: MFA_CHALLENGE_TTL_SEC });
    await resetRateLimit(kv, rateKey);

    const deviceId = `dev_${generateRandomToken(12)}`;
    const refreshToken = generateRandomToken(32);
    const refreshTokenHash = await sha256Base64Url(refreshToken);
    const nowMs = Date.now();

    const session: DeviceSessionRecord = {
      deviceId,
      deviceName,
      devicePlatform,
      refreshTokenHash,
      createdAt: nowMs,
      lastUsedAt: nowMs,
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

  // 5. Rotating Refresh Token (detects stolen refresh token reuse)
  app.post('/api/v1/auth/refresh', async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }
    const parsed = RefreshTokenRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: 'BAD_REQUEST', message: 'Validation failed' }, 400);
    }

    const kv = c.get('kv');
    const storage = c.get('storage');
    const { deviceId, refreshToken } = parsed.data;
    const rawSession = await kv.get(`device:${deviceId}`);
    if (!rawSession) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Unknown device session' }, 401);
    }
    const session = JSON.parse(rawSession) as DeviceSessionRecord;
    if (session.revoked) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Device session revoked' }, 401);
    }

    const incomingHash = await sha256Base64Url(refreshToken);
    if (
      session.previousRefreshTokenHash &&
      constantTimeEqualStrings(incomingHash, session.previousRefreshTokenHash)
    ) {
      // Reuse of a rotated token indicates possible theft -> revoke entire device session!
      session.revoked = true;
      await kv.put(`device:${deviceId}`, JSON.stringify(session), {
        expirationTtl: DEVICE_SESSION_TTL_SEC,
      });
      await logAudit(storage, {
        event: 'TOKEN_REFRESH_REUSE_DETECTED',
        deviceId,
        deviceName: session.deviceName,
        ipHash: await getClientIpHash(c),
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
    if (!meta) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Vault missing' }, 401);
    }

    const nextRefreshToken = generateRandomToken(32);
    const nextRefreshHash = await sha256Base64Url(nextRefreshToken);
    const updatedSession: DeviceSessionRecord = {
      ...session,
      previousRefreshTokenHash: session.refreshTokenHash,
      refreshTokenHash: nextRefreshHash,
      lastUsedAt: Date.now(),
    };
    await kv.put(`device:${deviceId}`, JSON.stringify(updatedSession), {
      expirationTtl: DEVICE_SESSION_TTL_SEC,
    });

    const { token: accessToken } = await signJwt(
      {
        sub: meta.vaultId,
        typ: 'access',
        deviceId,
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

  // 7. List active device sessions
  app.get('/api/v1/auth/devices', requireAuth, async (c) => {
    const auth = c.get('auth');
    const kv = c.get('kv');
    if (!kv.list) {
      return c.json({ devices: [] });
    }
    const listed = await kv.list({ prefix: 'device:' });
    const devices: DeviceSessionInfo[] = [];
    for (const key of listed.keys) {
      const raw = await kv.get(key.name);
      if (!raw) continue;
      const session = JSON.parse(raw) as DeviceSessionRecord;
      if (session.revoked) continue;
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

  // 8. Remote revoke device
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

  // 9. Rotate Master Password / Secret Key (re-wraps VaultKey without re-encrypting items)
  app.post('/api/v1/auth/rotate-master', requireAuth, async (c) => {
    const auth = c.get('auth');
    const kv = c.get('kv');
    const storage = c.get('storage');

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }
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

    const proofOk = await verifyClientAuthProof(
      parsed.data.currentClientAuthProof,
      authRecord.serverSalt,
      authRecord.serverAuthHash,
    );
    if (!proofOk) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid current credentials' }, 401);
    }

    const totpSecret = await decryptServerSecret(
      c.env.SERVER_ENC_KEY,
      authRecord.encryptedTotpSecret,
      totpAad(meta.vaultId),
    );
    const totpCheck = verifyTotpCode(totpSecret, parsed.data.totpCode, { window: 1 });
    if (!totpCheck.valid || totpCheck.matchedCounter === undefined) {
      return c.json({ error: 'UNAUTHORIZED', message: 'Invalid 2FA code' }, 401);
    }
    const replayKey = `totp:used:${meta.vaultId}:${totpCheck.matchedCounter}`;
    if (await kv.get(replayKey)) {
      return c.json({ error: 'UNAUTHORIZED', message: 'TOTP code already used' }, 401);
    }
    await kv.put(replayKey, '1', { expirationTtl: 120 });

    const now = Date.now();
    const newServerSalt = generateServerSalt();
    const newServerAuthHash = await hashClientAuthProof(
      parsed.data.newClientAuthProof,
      newServerSalt,
    );

    const updatedMeta = {
      ...meta,
      kdfParams: parsed.data.newKdfParams,
      kdfSalt: parsed.data.newKdfSalt,
      encryptedVaultKey: parsed.data.newEncryptedVaultKey,
      vaultRevision: meta.vaultRevision + 1,
      updatedAt: now,
    };

    await storage.saveVaultMeta(updatedMeta);
    await storage.saveAuthRecord({
      ...authRecord,
      serverSalt: newServerSalt,
      serverAuthHash: newServerAuthHash,
      updatedAt: now,
    });
    await kv.put(
      'vault:revision',
      JSON.stringify({ vaultRevision: updatedMeta.vaultRevision, updatedAt: now }),
    );

    let revokedDevices = 0;
    if (parsed.data.revokeOtherDevices && kv.list) {
      const listed = await kv.list({ prefix: 'device:' });
      for (const key of listed.keys) {
        if (key.name === `device:${auth.deviceId}`) continue;
        const raw = await kv.get(key.name);
        if (!raw) continue;
        const sess = JSON.parse(raw) as DeviceSessionRecord;
        if (!sess.revoked) {
          sess.revoked = true;
          await kv.put(key.name, JSON.stringify(sess), {
            expirationTtl: DEVICE_SESSION_TTL_SEC,
          });
          revokedDevices += 1;
        }
      }
    }

    await logAudit(storage, {
      event: 'MASTER_ROTATED',
      deviceId: auth.deviceId,
      deviceName: auth.deviceName,
      ipHash: await getClientIpHash(c),
      status: 'SUCCESS',
      detail: `revoked:${revokedDevices}`,
    });

    return c.json({
      vaultMeta: updatedMeta,
      revokedDevices,
    });
  });

  // 10. Fast KV-backed Vault Revision check
  app.get('/api/v1/vault/revision', requireAuth, async (c) => {
    const kv = c.get('kv');
    const storage = c.get('storage');

    const cached = await kv.get('vault:revision');
    if (cached) {
      return c.json(JSON.parse(cached) as { vaultRevision: number; updatedAt: number });
    }

    const meta = await storage.getVaultMeta();
    if (!meta) {
      return c.json({ error: 'NOT_FOUND', message: 'Vault not initialized' }, 404);
    }
    const payload = { vaultRevision: meta.vaultRevision, updatedAt: meta.updatedAt };
    await kv.put('vault:revision', JSON.stringify(payload));
    return c.json(payload);
  });

  // 11. Pull encrypted vault items
  app.get('/api/v1/vault/sync', requireAuth, async (c) => {
    const storage = c.get('storage');
    const meta = await storage.getVaultMeta();
    if (!meta) {
      return c.json({ error: 'NOT_FOUND', message: 'Vault not initialized' }, 404);
    }

    const sinceRaw = c.req.query('sinceUpdatedAt');
    const since = sinceRaw ? Number(sinceRaw) : undefined;
    let items = await storage.listItems();
    if (since !== undefined && Number.isFinite(since)) {
      items = items.filter((item) => item.updatedAt > since);
    }

    return c.json({
      vaultMeta: meta,
      items,
    });
  });

  // 12. Push encrypted items with optimistic locking
  app.post('/api/v1/vault/items', requireAuth, async (c) => {
    const auth = c.get('auth');
    const kv = c.get('kv');
    const storage = c.get('storage');

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid JSON body' }, 400);
    }
    const parsed = SyncPushRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: 'BAD_REQUEST', message: 'Validation failed', issues: parsed.error.issues },
        400,
      );
    }

    const meta = await storage.getVaultMeta();
    if (!meta) {
      return c.json({ error: 'NOT_FOUND', message: 'Vault not initialized' }, 404);
    }

    const existingItems = await storage.listItems();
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

    const now = Date.now();
    const nextRevision = meta.vaultRevision + 1;
    await storage.saveVaultMeta({
      ...meta,
      vaultRevision: nextRevision,
      updatedAt: now,
    });
    await kv.put(
      'vault:revision',
      JSON.stringify({ vaultRevision: nextRevision, updatedAt: now }),
    );

    await logAudit(storage, {
      event: 'VAULT_SYNC_PUSH',
      deviceId: auth.deviceId,
      deviceName: auth.deviceName,
      ipHash: await getClientIpHash(c),
      status: 'SUCCESS',
      detail: `items:${updatedItems.length}`,
    });

    return c.json({
      vaultRevision: nextRevision,
      updatedItems,
    });
  });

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
