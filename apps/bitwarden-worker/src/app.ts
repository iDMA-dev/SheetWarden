import { Hono, type Context } from 'hono';
import {
  constantTimeEqualStrings,
  generateTotpSecret,
  hashRecoveryCode,
  verifyTotpCode,
} from '@hugo-pass/crypto-core';
import {
  deleteRegistrationCode,
  formatPortalUpstreamError,
  getActiveRegistrationCode,
  getClientIpHash,
  getUserStorageBinding,
  isEmailAllowedForPortal,
  normalizeRegistrationCode,
  registerPortalRoutes,
  resolveEmailByUserId,
  resolveUserOAuthCredentials,
  saveUserStorageBinding,
} from './portal/routes.js';
import {
  decryptAtRest,
  encryptAtRest,
  generateRandomToken,
  generateUuid,
  hashMasterPasswordServer,
  sha256Base64Url,
  sha256Hex,
  verifyMasterPasswordServer,
} from './security/crypto.js';
import {
  signAccessJwt,
  signRegisterVerifyJwt,
  verifyAccessJwt,
  verifyRegisterVerifyJwt,
} from './security/jwt.js';
import {
  checkRateLimit,
  recordRateLimitFailure,
  resetRateLimit,
} from './security/rate-limit.js';
import {
  buildAccountKeys,
  buildUserDecryptionOptions,
  serializeCipher,
  serializeFolder,
  serializeProfile,
  serializeSync,
} from './serializers.js';
import { D1KVStore } from './storage/d1-kv.js';
import { GoogleSheetsBitwardenAdapter } from './storage/google-sheets.js';
import type { BitwardenStorageAdapter } from './storage/interface.js';
import type {
  BitwardenWorkerEnv,
  BwCipherRecord,
  BwDeviceRecord,
  BwFolderRecord,
  BwUserRecord,
  KVStore,
  UserStorageBinding,
} from './types.js';

const ACCESS_TOKEN_TTL_SEC = 3600;
const DEVICE_TTL_SEC = 30 * 24 * 60 * 60;
const MAX_LOGIN_ATTEMPTS = 5;
const RATE_LIMIT_WINDOW_SEC = 15 * 60;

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

function getOrigin(c: Context): string {
  const url = new URL(c.req.url);
  return `${url.protocol}//${url.host}`;
}

async function readFlexibleBody(c: Context): Promise<Record<string, string>> {
  const ct = (c.req.header('Content-Type') ?? '').toLowerCase();
  const rawText = await c.req.text();
  const out: Record<string, string> = {};
  if (!rawText) return out;

  if (ct.includes('application/json')) {
    const json = JSON.parse(rawText) as Record<string, unknown>;
    for (const [k, v] of Object.entries(json)) {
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
    type: Number.isInteger(typeNum) ? typeNum : 1,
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

export function createBitwardenApp(options: CreateBitwardenAppOptions = {}) {
  const app = new Hono<{
    Bindings: BitwardenWorkerEnv;
    Variables: {
      kv: KVStore;
      auth: AuthVars;
    };
  }>();

  app.onError((err, c) => {
    let pathname = '';
    try {
      pathname = new URL(c.req.url).pathname;
    } catch {
      pathname = c.req.path;
    }
    console.error(
      '[sheetwarden error]',
      c.req.method,
      pathname,
      err instanceof Error ? err.message : String(err),
    );
    if (pathname.startsWith('/portal/')) {
      const formatted = formatPortalUpstreamError(err);
      return c.json({ error: formatted.message }, formatted.status);
    }
    if (err instanceof StorageNotConnectedError) {
      return c.json(bwError(err.message), 400);
    }
    return c.json(bwError('Internal server error'), 500);
  });

  // CORS + Security Headers
  app.use('*', async (c, next) => {
    const origin = c.req.header('Origin');

    if (c.req.method === 'OPTIONS') {
      c.header('Access-Control-Allow-Origin', origin ?? '*');
      c.header('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,PATCH,OPTIONS');
      c.header(
        'Access-Control-Allow-Headers',
        'Authorization,Content-Type,Accept,Device-Type,Device-Identifier,Bitwarden-Client-Name,Bitwarden-Client-Version,Auth-Email,X-Request-Email,Pragma,Cache-Control',
      );
      c.header('Access-Control-Allow-Credentials', 'true');
      c.header('Access-Control-Max-Age', '86400');
      c.header('Vary', 'Origin');
      return c.body(null, 204);
    }

    await next();

    if (origin) {
      c.header('Access-Control-Allow-Origin', origin);
      c.header('Access-Control-Allow-Credentials', 'true');
      c.header('Vary', 'Origin');
    }
    c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Cache-Control', 'no-store');
  });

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

  // Register Web Portal UI & Google OAuth/Drive Routes
  registerPortalRoutes(app, { fetchImpl: options.googleFetchImpl });

  async function resolveStorage(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: { kv: KVStore; auth: AuthVars };
    }>,
    ctx: { email?: string; userId?: string },
  ): Promise<{ storage: BitwardenStorageAdapter; binding: UserStorageBinding | null }> {
    const kv = c.get('kv');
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
    const encKey = encryptSheet ? c.env.SERVER_ENC_KEY : undefined;

    if (binding?.provider === 'google-oauth' && binding.encryptedRefreshToken) {
      const [refreshToken, oauth] = await Promise.all([
        decryptAtRest(
          c.env.SERVER_ENC_KEY,
          binding.encryptedRefreshToken,
          oauthRefreshAad(binding.email),
        ),
        resolveUserOAuthCredentials(c.env, binding),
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
        fetchImpl: options.googleFetchImpl,
      });
      return { storage, binding };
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
        fetchImpl: options.googleFetchImpl,
      });
      return { storage, binding: null };
    }

    throw new StorageNotConnectedError(getOrigin(c));
  }

  async function requireAuth(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: { kv: KVStore; auth: AuthVars };
    }>,
    next: () => Promise<void>,
  ) {
    const header = c.req.header('Authorization');
    if (!header?.startsWith('Bearer ')) {
      return c.json(bwError('Unauthorized'), 401);
    }
    const token = header.slice('Bearer '.length).trim();
    const claims = await verifyAccessJwt(token, c.env.JWT_SECRET);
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

    const rawDevice = await kv.get(`bw:device:${claims.device}`);
    if (!rawDevice) {
      return c.json(bwError('Device session expired'), 401);
    }
    const device = JSON.parse(rawDevice) as BwDeviceRecord;
    if (device.revoked || device.userId !== user.id) {
      return c.json(bwError('Device session revoked'), 401);
    }

    c.set('auth', { user, deviceId: claims.device, storage });
    await next();
  }

  async function bumpUserRevision(
    storage: BitwardenStorageAdapter,
    kv: KVStore,
    user: BwUserRecord,
  ): Promise<BwUserRecord> {
    const nowMs = Date.now();
    const updated: BwUserRecord = {
      ...user,
      revisionDate: nowMs,
      updatedAt: new Date(nowMs).toISOString(),
    };
    await storage.saveUser(updated);
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));
    return updated;
  }

  // Health & Config endpoints
  app.get('/health', (c) => c.json({ ok: true, service: 'sheetwarden' }));
  app.get('/alive', (c) => c.json(new Date().toISOString()));
  app.get('/api/alive', (c) => c.json(new Date().toISOString()));
  app.get('/api/now', (c) => c.json(new Date().toISOString()));

  app.get('/api/config', (c) => {
    const origin = getOrigin(c);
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
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    let body: { email?: string } = {};
    try {
      body = (await c.req.json()) as { email?: string };
    } catch {
      return c.json(bwError('Invalid JSON'), 400);
    }
    const email = (body.email ?? '').trim().toLowerCase();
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

  app.post('/identity/accounts/prelogin', handlePrelogin);
  app.post('/api/accounts/prelogin', handlePrelogin);
  app.post('/identity/accounts/prelogin/password', handlePrelogin);
  app.post('/api/accounts/prelogin/password', handlePrelogin);
  app.get('/api/devices/knowndevice', (c) => c.json(true));
  app.get('/devices/knowndevice', (c) => c.json(true));

  // Registration (Multi-User BYO Google Sheet)
  app.post('/identity/accounts/register/send-verification-email', async (c) => {
    let body: { email?: string; name?: string } = {};
    try {
      body = (await c.req.json()) as { email?: string; name?: string };
    } catch {
      return c.json(bwError('Invalid JSON'), 400);
    }

    const email = (body.email ?? '').trim().toLowerCase();
    if (!email || !email.includes('@')) {
      return c.json(bwError('Valid email is required'), 400);
    }
    const regName =
      typeof body.name === 'string' && body.name.trim()
        ? body.name.trim().slice(0, 100)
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
        c.get('kv'),
        c.env.SERVER_ENC_KEY,
        email,
      );
      if (!activeCode) {
        return c.json(
          bwError(
            `Registration is currently locked or expired. Open ${getOrigin(c)}/ and click "Open Registration (5 min)" first.`,
          ),
          400,
        );
      }
    }

    const token = await signRegisterVerifyJwt(
      email,
      c.env.JWT_SECRET,
      1800,
      Math.floor(Date.now() / 1000),
      regName,
    );
    return c.json(token);
  });

  async function registerUser(
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: { kv: KVStore; auth: AuthVars };
    }>,
    requireVerifyToken: boolean,
  ) {
    let body: Record<string, unknown>;
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      console.warn('[sheetwarden register 400]', 'invalid_json');
      return c.json(bwError('Invalid JSON'), 400);
    }

    const email = String(body.email ?? '').trim().toLowerCase();
    const mpAuth = (body.masterPasswordAuthentication ??
      body.MasterPasswordAuthentication ??
      body.masterPasswordAuthenticationData) as Record<string, unknown> | undefined;
    const mpUnlock = (body.masterPasswordUnlock ??
      body.MasterPasswordUnlock ??
      body.masterPasswordUnlockData) as Record<string, unknown> | undefined;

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

    const kdfObj = (mpAuth?.kdf ??
      mpAuth?.Kdf ??
      mpUnlock?.kdf ??
      mpUnlock?.Kdf ??
      body) as Record<string, unknown>;
    const parsedKdf = Number(kdfObj.kdfType ?? kdfObj.kdf ?? body.kdf ?? 0);
    const parsedKdfIterations = Number(
      kdfObj.iterations ?? kdfObj.kdfIterations ?? body.kdfIterations ?? 600000,
    );
    const rawKdfMemory = kdfObj.memory ?? kdfObj.kdfMemory ?? body.kdfMemory;
    const rawKdfParallelism =
      kdfObj.parallelism ?? kdfObj.kdfParallelism ?? body.kdfParallelism;

    let hint = body.masterPasswordHint ? String(body.masterPasswordHint) : null;
    const accountKeysRaw = (body.accountKeys ?? body.AccountKeys) as
      | Record<string, unknown>
      | undefined;
    const legacyKeys = (body.userAsymmetricKeys ?? body.keys) as
      | { publicKey?: string; encryptedPrivateKey?: string }
      | undefined;
    const pkePair = (accountKeysRaw?.publicKeyEncryptionKeyPair ??
      accountKeysRaw?.PublicKeyEncryptionKeyPair) as
      | { publicKey?: string; wrappedPrivateKey?: string; signedPublicKey?: string }
      | undefined;
    const sigPairRaw = (accountKeysRaw?.signatureKeyPair ??
      accountKeysRaw?.SignatureKeyPair) as
      | { signatureAlgorithm?: string; wrappedSigningKey?: string; verifyingKey?: string }
      | undefined;
    const secStateRaw = (accountKeysRaw?.securityState ??
      accountKeysRaw?.SecurityState) as
      | { securityState?: string; securityVersion?: number }
      | undefined;

    const publicKey =
      pkePair?.publicKey ??
      (accountKeysRaw?.accountPublicKey as string | undefined) ??
      legacyKeys?.publicKey ??
      null;
    const privateKey =
      pkePair?.wrappedPrivateKey ??
      (accountKeysRaw?.userKeyEncryptedAccountPrivateKey as string | undefined) ??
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

    let verifiedName: string | null = null;
    if (requireVerifyToken) {
      const verifyToken = String(body.emailVerificationToken ?? '')
        .trim()
        .replace(/^"|"$/g, '');
      const verified = await verifyRegisterVerifyJwt(verifyToken, c.env.JWT_SECRET);
      if (!verified || verified.email !== email) {
        console.warn('[sheetwarden register 400]', 'invalid_verify_token');
        return c.json(bwError('Invalid or expired email verification token'), 400);
      }
      verifiedName = verified.name ?? null;
    }

    let name = body.name ? String(body.name) : verifiedName;

    if (!isEmailAllowedForPortal(email, c.env)) {
      return c.json(bwError('Email is not allowed to register on this server.'), 403);
    }

    const kv = c.get('kv');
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

    await storage.ensureSchema();
    if (await storage.getUserByEmail(email)) {
      console.warn('[sheetwarden register 400]', 'already_registered');
      return c.json(bwError('Email is already registered.'), 400);
    }

    if (binding) {
      const ipHash = await getIpHash(c);
      const regRateKey = `bw:rl:reg:${ipHash}:${email}`;
      const rl = await checkRateLimit(kv, regRateKey, MAX_LOGIN_ATTEMPTS);
      if (!rl.allowed) {
        c.header('Retry-After', String(rl.retryAfterSeconds));
        return c.json(
          bwError('Too many invalid registration code attempts. Try again later.'),
          429,
        );
      }

      const activeCode = await getActiveRegistrationCode(
        kv,
        c.env.SERVER_ENC_KEY,
        email,
      );
      if (!activeCode) {
        console.warn('[sheetwarden register 400]', 'reg_window_expired');
        return c.json(
          bwError(
            `Registration is currently locked or expired. Open ${getOrigin(c)}/ and click "Open Registration (5 min)" first.`,
          ),
          400,
        );
      }

      const reqIpHash = await getClientIpHash(c);
      const matchedSameIp = Boolean(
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
        await recordRateLimitFailure(kv, regRateKey, RATE_LIMIT_WINDOW_SEC);
        await storage.appendAuditLog({
          timestamp: new Date().toISOString(),
          event: 'REGISTER_CODE_FAIL',
          deviceId: 'setup',
          ipHash,
          status: 'FAILURE',
          detail: email,
        });
        console.warn('[sheetwarden register 400]', 'reg_network_or_code_mismatch');
        return c.json(
          bwError(
            `Registration from a different network requires the 8-character Portal code. Open ${getOrigin(c)}/ on the same network (no code needed), or paste the 8-character code into the "Name" or "Master password hint" field.`,
          ),
          400,
        );
      }

      await resetRateLimit(kv, regRateKey);
      await deleteRegistrationCode(kv, email);
      if (matchedHint) {
        hint = null;
      }
      if (matchedName) {
        name = null;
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
      kdfMemory:
        rawKdfMemory !== undefined && rawKdfMemory !== null
          ? Number(rawKdfMemory)
          : null,
      kdfParallelism:
        rawKdfParallelism !== undefined && rawKdfParallelism !== null
          ? Number(rawKdfParallelism)
          : null,
      securityStamp: generateUuid(),
      revisionDate: nowMs,
      twoFactorEnabled: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    await storage.saveUser(user);
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));
    if (binding) {
      await saveUserStorageBinding(kv, {
        ...binding,
        userId: user.id,
        updatedAt: nowIso,
      });
    } else {
      await kv.put(`bw:binding:uid:${user.id}`, email);
    }

    await storage.appendAuditLog({
      timestamp: nowIso,
      event: 'USER_REGISTERED',
      deviceId: 'setup',
      ipHash: await getIpHash(c),
      status: 'SUCCESS',
      detail: email,
    });

    return c.json({
      object: requireVerifyToken ? 'registerFinish' : 'register',
      captchaBypassToken: null,
    });
  }

  app.post('/identity/accounts/register/finish', (c) => registerUser(c, true));
  app.post('/identity/accounts/register', (c) => registerUser(c, false));
  app.post('/api/accounts/register', (c) => registerUser(c, false));

  const handlePasswordHint = (
    c: Context<{
      Bindings: BitwardenWorkerEnv;
      Variables: { kv: KVStore; auth: AuthVars };
    }>,
  ) =>
    c.json(
      bwError(
        `For your security, password hints are never emailed or shown publicly. Sign in with Google at ${getOrigin(c)}/ to view your saved Master Password Hint.`,
      ),
      400,
    );
  app.post('/api/accounts/password-hint', handlePasswordHint);
  app.post('/identity/accounts/password-hint', handlePasswordHint);

  // OAuth2 Connect Token (Login & Refresh)
  async function handleConnectToken(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const kv = c.get('kv');
    const ipHash = await getIpHash(c);

    let form: Record<string, string>;
    try {
      form = await readFlexibleBody(c);
    } catch {
      return c.json({ error: 'invalid_request', error_description: 'Invalid body' }, 400);
    }

    const grantType = form.grant_type ?? '';
    const deviceIdentifier = form.deviceidentifier || generateUuid();
    const deviceName = form.devicename || 'Bitwarden Client';
    const deviceType = Number(form.devicetype ?? '0') || 0;

    if (grantType === 'refresh_token') {
      const incomingRefresh = form.refresh_token ?? '';
      if (!incomingRefresh) {
        return c.json(
          { error: 'invalid_grant', error_description: 'Missing refresh_token' },
          400,
        );
      }

      const incomingHash = await sha256Base64Url(incomingRefresh);
      const devIdFromIndex = await kv.get(`bw:rt:${incomingHash}`);
      if (!devIdFromIndex) {
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const rawDevice = await kv.get(`bw:device:${devIdFromIndex}`);
      if (!rawDevice) {
        return c.json({ error: 'invalid_grant' }, 400);
      }
      const device = JSON.parse(rawDevice) as BwDeviceRecord;
      if (
        device.revoked ||
        !constantTimeEqualStrings(incomingHash, device.refreshTokenHash)
      ) {
        return c.json({ error: 'invalid_grant' }, 400);
      }

      let storage: BitwardenStorageAdapter;
      try {
        storage = (await resolveStorage(c, { userId: device.userId })).storage;
      } catch {
        return c.json({ error: 'invalid_grant' }, 400);
      }
      const user = await storage.getUserById(device.userId);
      if (!user) {
        return c.json({ error: 'invalid_grant' }, 400);
      }

      const nextRefresh = generateRandomToken(32);
      const nextRefreshHash = await sha256Base64Url(nextRefresh);
      await kv.delete(`bw:rt:${incomingHash}`);
      await kv.put(`bw:rt:${nextRefreshHash}`, device.deviceIdentifier, {
        expirationTtl: DEVICE_TTL_SEC,
      });

      device.refreshTokenHash = nextRefreshHash;
      device.lastUsedAt = Date.now();
      await kv.put(`bw:device:${device.deviceIdentifier}`, JSON.stringify(device), {
        expirationTtl: DEVICE_TTL_SEC,
      });

      const accessToken = await signAccessJwt(
        {
          issuer: `${getOrigin(c)}/identity`,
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

    if (grantType !== 'password') {
      return c.json(
        { error: 'unsupported_grant_type', error_description: 'Unsupported grant_type' },
        400,
      );
    }

    const email = (form.username ?? '').trim().toLowerCase();
    const rateKey = `bw:rl:login:${ipHash}:${email}`;
    const rl = await checkRateLimit(kv, rateKey, MAX_LOGIN_ATTEMPTS);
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
      await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
      await storage.appendAuditLog({
        timestamp: new Date().toISOString(),
        event: 'LOGIN_PASSWORD_FAIL',
        deviceId: deviceIdentifier,
        ipHash,
        status: 'FAILURE',
        detail: email,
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

      if (provider === '0') {
        if (!user.encryptedTotpSecret) {
          return c.json(
            { error: 'invalid_grant', error_description: '2FA misconfigured' },
            400,
          );
        }
        const secret = await decryptAtRest(
          c.env.SERVER_ENC_KEY,
          user.encryptedTotpSecret,
          totpAad(user.id),
        );
        const totpCheck = verifyTotpCode(secret, twoFactorToken, { window: 1 });
        if (!totpCheck.valid || totpCheck.matchedCounter === undefined) {
          await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
          await storage.appendAuditLog({
            timestamp: new Date().toISOString(),
            event: 'LOGIN_2FA_FAIL',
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
        if (await kv.get(replayKey)) {
          await recordRateLimitFailure(kv, rateKey, RATE_LIMIT_WINDOW_SEC);
          return c.json(
            {
              error: 'invalid_grant',
              error_description: 'Two factor token already used.',
            },
            400,
          );
        }
        await kv.put(replayKey, '1', { expirationTtl: 120 });

        if (remember) {
          issuedTwoFactorToken = generateRandomToken(32);
          const rememberHash = await sha256Base64Url(issuedTwoFactorToken);
          await kv.put(`bw:2fa:remember:${user.id}:${deviceIdentifier}`, rememberHash, {
            expirationTtl: DEVICE_TTL_SEC,
          });
        }
      } else if (provider === '5') {
        const expectedHash = await kv.get(`bw:2fa:remember:${user.id}:${deviceIdentifier}`);
        const incomingHash = await sha256Base64Url(twoFactorToken);
        if (!expectedHash || !constantTimeEqualStrings(incomingHash, expectedHash)) {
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
      } else {
        return c.json(
          { error: 'invalid_grant', error_description: 'Unsupported 2FA provider.' },
          400,
        );
      }
    }

    await resetRateLimit(kv, rateKey);

    if (binding && binding.userId !== user.id) {
      await saveUserStorageBinding(kv, {
        ...binding,
        userId: user.id,
        updatedAt: new Date().toISOString(),
      });
    } else {
      await kv.put(`bw:binding:uid:${user.id}`, user.email);
    }

    const refreshToken = generateRandomToken(32);
    const refreshTokenHash = await sha256Base64Url(refreshToken);
    const nowMs = Date.now();

    const device: BwDeviceRecord = {
      deviceIdentifier,
      deviceName,
      deviceType,
      userId: user.id,
      refreshTokenHash,
      createdAt: nowMs,
      lastUsedAt: nowMs,
      revoked: false,
    };

    await kv.put(`bw:device:${deviceIdentifier}`, JSON.stringify(device), {
      expirationTtl: DEVICE_TTL_SEC,
    });
    await kv.put(`bw:rt:${refreshTokenHash}`, deviceIdentifier, {
      expirationTtl: DEVICE_TTL_SEC,
    });

    const accessToken = await signAccessJwt(
      {
        issuer: `${getOrigin(c)}/identity`,
        userId: user.id,
        email: user.email,
        name: user.name,
        securityStamp: user.securityStamp,
        deviceIdentifier,
      },
      c.env.JWT_SECRET,
      ACCESS_TOKEN_TTL_SEC,
    );

    await storage.appendAuditLog({
      timestamp: new Date(nowMs).toISOString(),
      event: user.twoFactorEnabled ? 'LOGIN_2FA_OK' : 'LOGIN_OK',
      deviceId: deviceIdentifier,
      ipHash,
      status: 'SUCCESS',
      detail: `${email} (${deviceName})`,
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

  app.post('/identity/connect/token', handleConnectToken);
  app.post('/connect/token', handleConnectToken);

  // Account Profile & Revision
  app.get('/api/accounts/revision-date', requireAuth, async (c) => {
    const kv = c.get('kv');
    const { user } = c.get('auth');
    const cached = await kv.get(`bw:revision_date:${user.id}`);
    if (cached) {
      return c.json(Number(cached));
    }
    await kv.put(`bw:revision_date:${user.id}`, String(user.revisionDate));
    return c.json(user.revisionDate);
  });

  app.get('/api/accounts/profile', requireAuth, (c) => {
    return c.json(serializeProfile(c.get('auth').user));
  });

  app.post('/api/accounts/verify-password', requireAuth, async (c) => {
    const body = (await c.req.json()) as { masterPasswordHash?: string };
    const { user } = c.get('auth');
    const ok = await verifyMasterPasswordServer(
      body.masterPasswordHash ?? '',
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok) {
      return c.json(bwError('Invalid password.'), 400);
    }
    return c.json({});
  });

  app.post('/api/accounts/password', requireAuth, async (c) => {
    const body = (await c.req.json()) as {
      masterPasswordHash?: string;
      newMasterPasswordHash?: string;
      key?: string;
      masterPasswordHint?: string | null;
    };
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');

    const ok = await verifyMasterPasswordServer(
      body.masterPasswordHash ?? '',
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok || !body.newMasterPasswordHash || !body.key) {
      return c.json(bwError('Invalid password update payload.'), 400);
    }

    const newSalt = generateRandomToken(16);
    const newServerHash = await hashMasterPasswordServer(body.newMasterPasswordHash, newSalt);
    const nowMs = Date.now();
    const updated: BwUserRecord = {
      ...user,
      masterPasswordSalt: newSalt,
      masterPasswordHash: newServerHash,
      key: body.key,
      masterPasswordHint:
        body.masterPasswordHint !== undefined
          ? body.masterPasswordHint
          : user.masterPasswordHint,
      securityStamp: generateUuid(),
      revisionDate: nowMs,
      updatedAt: new Date(nowMs).toISOString(),
    };
    await storage.saveUser(updated);
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));
    return c.json({});
  });

  app.post('/api/accounts/kdf', requireAuth, async (c) => {
    const body = (await c.req.json()) as {
      authenticationData?: {
        masterPasswordHash?: string;
        kdf?: number;
        kdfIterations?: number;
        kdfMemory?: number | null;
        kdfParallelism?: number | null;
      };
      unlockData?: { masterPasswordUserKey?: string };
      masterPasswordHash?: string;
      newMasterPasswordHash?: string;
      key?: string;
      kdf?: number;
      kdfIterations?: number;
      kdfMemory?: number | null;
      kdfParallelism?: number | null;
    };

    const { user, storage } = c.get('auth');
    const kv = c.get('kv');

    const currentPw = body.masterPasswordHash ?? '';
    const ok = await verifyMasterPasswordServer(
      currentPw,
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok) {
      return c.json(bwError('Invalid master password.'), 400);
    }

    const newPw =
      body.authenticationData?.masterPasswordHash ?? body.newMasterPasswordHash;
    const newKey = body.unlockData?.masterPasswordUserKey ?? body.key;
    if (!newPw || !newKey) {
      return c.json(bwError('Missing updated KDF key data.'), 400);
    }

    const newSalt = generateRandomToken(16);
    const newServerHash = await hashMasterPasswordServer(newPw, newSalt);
    const nowMs = Date.now();

    const updated: BwUserRecord = {
      ...user,
      masterPasswordSalt: newSalt,
      masterPasswordHash: newServerHash,
      key: newKey,
      kdf: body.authenticationData?.kdf ?? body.kdf ?? user.kdf,
      kdfIterations:
        body.authenticationData?.kdfIterations ??
        body.kdfIterations ??
        user.kdfIterations,
      kdfMemory:
        body.authenticationData?.kdfMemory !== undefined
          ? body.authenticationData.kdfMemory
          : (body.kdfMemory ?? user.kdfMemory),
      kdfParallelism:
        body.authenticationData?.kdfParallelism !== undefined
          ? body.authenticationData.kdfParallelism
          : (body.kdfParallelism ?? user.kdfParallelism),
      securityStamp: generateUuid(),
      revisionDate: nowMs,
      updatedAt: new Date(nowMs).toISOString(),
    };
    await storage.saveUser(updated);
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));
    return c.json({});
  });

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

  app.post('/api/two-factor/get-authenticator', requireAuth, async (c) => {
    const body = (await c.req.json()) as { masterPasswordHash?: string };
    const { user, storage } = c.get('auth');

    const ok = await verifyMasterPasswordServer(
      body.masterPasswordHash ?? '',
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok) {
      return c.json(bwError('Invalid password.'), 400);
    }

    let secret: string;
    if (user.twoFactorEnabled && user.encryptedTotpSecret) {
      secret = await decryptAtRest(
        c.env.SERVER_ENC_KEY,
        user.encryptedTotpSecret,
        totpAad(user.id),
      );
    } else {
      secret = generateTotpSecret(20);
      const pendingEnc = await encryptAtRest(
        c.env.SERVER_ENC_KEY,
        secret,
        totpAad(user.id),
      );
      await storage.saveUser({
        ...user,
        pendingEncryptedTotpSecret: pendingEnc,
        updatedAt: new Date().toISOString(),
      });
    }

    return c.json({
      enabled: user.twoFactorEnabled,
      key: secret,
      object: 'twoFactorAuthenticator',
    });
  });

  async function enableAuthenticator(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const body = (await c.req.json()) as {
      masterPasswordHash?: string;
      token?: string;
      key?: string;
    };
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');

    const ok = await verifyMasterPasswordServer(
      body.masterPasswordHash ?? '',
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok) {
      return c.json(bwError('Invalid password.'), 400);
    }

    const encryptedPending =
      user.pendingEncryptedTotpSecret ?? user.encryptedTotpSecret;
    const secret = encryptedPending
      ? await decryptAtRest(c.env.SERVER_ENC_KEY, encryptedPending, totpAad(user.id))
      : body.key;
    if (!secret) {
      return c.json(bwError('No TOTP key initialized.'), 400);
    }

    const verified = verifyTotpCode(secret, body.token ?? '', { window: 1 });
    if (!verified.valid || verified.matchedCounter === undefined) {
      return c.json(bwError('Invalid verification code.'), 400);
    }

    await kv.put(`bw:totp:used:${user.id}:${verified.matchedCounter}`, '1', {
      expirationTtl: 120,
    });

    const recoveryCode = generateRandomToken(16).toUpperCase().replace(/[^A-Z0-9]/g, '');
    const encryptedTotpSecret = await encryptAtRest(
      c.env.SERVER_ENC_KEY,
      secret,
      totpAad(user.id),
    );
    const nowMs = Date.now();
    await storage.saveUser({
      ...user,
      twoFactorEnabled: true,
      encryptedTotpSecret,
      pendingEncryptedTotpSecret: undefined,
      recoveryCodeHash: hashRecoveryCode(recoveryCode, user.id),
      revisionDate: nowMs,
      updatedAt: new Date(nowMs).toISOString(),
    });
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));

    return c.json({
      enabled: true,
      key: secret,
      recoveryCode,
      object: 'twoFactorAuthenticator',
    });
  }

  app.put('/api/two-factor/authenticator', requireAuth, enableAuthenticator);
  app.post('/api/two-factor/authenticator', requireAuth, enableAuthenticator);

  async function disableTwoFactor(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const body = (await c.req.json()) as {
      masterPasswordHash?: string;
      type?: number;
    };
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');

    const ok = await verifyMasterPasswordServer(
      body.masterPasswordHash ?? '',
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok) {
      return c.json(bwError('Invalid password.'), 400);
    }

    const nowMs = Date.now();
    await storage.saveUser({
      ...user,
      twoFactorEnabled: false,
      encryptedTotpSecret: undefined,
      pendingEncryptedTotpSecret: undefined,
      revisionDate: nowMs,
      updatedAt: new Date(nowMs).toISOString(),
    });
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));

    return c.json({
      enabled: false,
      type: body.type ?? 0,
      object: 'twoFactorProvider',
    });
  }

  app.put('/api/two-factor/disable', requireAuth, disableTwoFactor);
  app.post('/api/two-factor/disable', requireAuth, disableTwoFactor);

  app.post('/api/two-factor/get-recover', requireAuth, async (c) => {
    const body = (await c.req.json()) as { masterPasswordHash?: string };
    const { user, storage } = c.get('auth');
    const ok = await verifyMasterPasswordServer(
      body.masterPasswordHash ?? '',
      user.masterPasswordSalt,
      user.masterPasswordHash,
    );
    if (!ok) {
      return c.json(bwError('Invalid password.'), 400);
    }
    const code = generateRandomToken(16).toUpperCase().replace(/[^A-Z0-9]/g, '');
    await storage.saveUser({
      ...user,
      recoveryCodeHash: hashRecoveryCode(code, user.id),
      updatedAt: new Date().toISOString(),
    });
    return c.json({ code, object: 'twoFactorRecover' });
  });

  app.post('/api/two-factor/recover', async (c) => {
    const body = (await c.req.json()) as {
      email?: string;
      masterPasswordHash?: string;
      recoveryCode?: string;
    };
    const kv = c.get('kv');
    const email = (body.email ?? '').trim().toLowerCase();

    let storage: BitwardenStorageAdapter;
    try {
      storage = (await resolveStorage(c, { email })).storage;
    } catch (err) {
      if (err instanceof StorageNotConnectedError) {
        return c.json(bwError(err.message), 400);
      }
      throw err;
    }

    const user = await storage.getUserByEmail(email);

    if (
      !user ||
      !user.recoveryCodeHash ||
      !(await verifyMasterPasswordServer(
        body.masterPasswordHash ?? '',
        user.masterPasswordSalt,
        user.masterPasswordHash,
      ))
    ) {
      return c.json(bwError('Invalid credentials.'), 400);
    }

    const candidateHash = hashRecoveryCode(body.recoveryCode ?? '', user.id);
    if (!constantTimeEqualStrings(candidateHash, user.recoveryCodeHash)) {
      return c.json(bwError('Invalid recovery code.'), 400);
    }

    const nowMs = Date.now();
    await storage.saveUser({
      ...user,
      twoFactorEnabled: false,
      encryptedTotpSecret: undefined,
      recoveryCodeHash: undefined,
      securityStamp: generateUuid(),
      revisionDate: nowMs,
      updatedAt: new Date(nowMs).toISOString(),
    });
    await kv.put(`bw:revision_date:${user.id}`, String(nowMs));
    return c.json({});
  });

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
    const id = c.req.param('id');
    const folders = await storage.listFolders(user.id);
    const found = folders.find((f) => f.id === id);
    if (!found) return c.json(bwError('Folder not found'), 404);
    return c.json(serializeFolder(found));
  });

  app.post('/api/folders', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const body = (await c.req.json()) as { name?: string };
    if (!body.name) return c.json(bwError('Folder name is required'), 400);

    const folder: BwFolderRecord = {
      id: generateUuid(),
      userId: user.id,
      name: body.name,
      revisionDate: new Date().toISOString(),
    };
    await storage.upsertFolder(folder);
    await bumpUserRevision(storage, kv, user);
    return c.json(serializeFolder(folder));
  });

  async function updateFolder(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const id = c.req.param('id');
    const body = (await c.req.json()) as { name?: string };
    const folders = await storage.listFolders(user.id);
    const existing = folders.find((f) => f.id === id);
    if (!existing) return c.json(bwError('Folder not found'), 404);

    const updated: BwFolderRecord = {
      ...existing,
      name: body.name ?? existing.name,
      revisionDate: new Date().toISOString(),
    };
    await storage.upsertFolder(updated);
    await bumpUserRevision(storage, kv, user);
    return c.json(serializeFolder(updated));
  }

  app.put('/api/folders/:id', requireAuth, updateFolder);
  app.post('/api/folders/:id', requireAuth, updateFolder);

  app.delete('/api/folders/:id', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const id = c.req.param('id');
    if (!id) return c.json(bwError('Missing folder id'), 400);

    const folders = await storage.listFolders(user.id);
    if (!folders.some((f) => f.id === id)) {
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
    await bumpUserRevision(storage, kv, user);
    return c.json({});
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
    const id = c.req.param('id');
    const ciphers = await storage.listCiphers(user.id);
    const found = ciphers.find((item) => item.id === id);
    if (!found) return c.json(bwError('Cipher not found'), 404);
    return c.json(serializeCipher(found, true));
  });

  async function createCipher(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const rawBody = (await c.req.json()) as Record<string, unknown>;
    const cipher = buildCipherFromPayload(user.id, rawBody);
    await storage.upsertCiphers([cipher]);
    await bumpUserRevision(storage, kv, user);
    return c.json(serializeCipher(cipher, true));
  }

  app.post('/api/ciphers', requireAuth, createCipher);
  app.post('/api/ciphers/create', requireAuth, createCipher);

  async function updateCipher(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const id = c.req.param('id');
    const ciphers = await storage.listCiphers(user.id);
    const existing = ciphers.find((item) => item.id === id);
    if (!existing) return c.json(bwError('Cipher not found'), 404);

    const rawBody = (await c.req.json()) as Record<string, unknown>;
    const updated = buildCipherFromPayload(user.id, rawBody, existing);
    await storage.upsertCiphers([updated]);
    await bumpUserRevision(storage, kv, user);
    return c.json(serializeCipher(updated, true));
  }

  app.put('/api/ciphers/:id', requireAuth, updateCipher);
  app.post('/api/ciphers/:id', requireAuth, updateCipher);

  // Soft Delete (Trash)
  app.put('/api/ciphers/:id/delete', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const id = c.req.param('id');
    const ciphers = await storage.listCiphers(user.id);
    const existing = ciphers.find((item) => item.id === id);
    if (!existing) return c.json(bwError('Cipher not found'), 404);

    const nowIso = new Date().toISOString();
    const updated: BwCipherRecord = {
      ...existing,
      deletedDate: nowIso,
      revisionDate: nowIso,
    };
    await storage.upsertCiphers([updated]);
    await bumpUserRevision(storage, kv, user);
    return c.json(serializeCipher(updated, true));
  });

  app.put('/api/ciphers/delete', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const body = (await c.req.json()) as { ids?: string[] };
    const idSet = new Set(body.ids ?? []);
    const ciphers = await storage.listCiphers(user.id);
    const nowIso = new Date().toISOString();
    const updates = ciphers
      .filter((item) => idSet.has(item.id))
      .map((item) => ({ ...item, deletedDate: nowIso, revisionDate: nowIso }));
    if (updates.length > 0) {
      await storage.upsertCiphers(updates);
      await bumpUserRevision(storage, kv, user);
    }
    return c.json({});
  });

  // Restore from Trash
  app.put('/api/ciphers/:id/restore', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const id = c.req.param('id');
    const ciphers = await storage.listCiphers(user.id);
    const existing = ciphers.find((item) => item.id === id);
    if (!existing) return c.json(bwError('Cipher not found'), 404);

    const updated: BwCipherRecord = {
      ...existing,
      deletedDate: null,
      revisionDate: new Date().toISOString(),
    };
    await storage.upsertCiphers([updated]);
    await bumpUserRevision(storage, kv, user);
    return c.json(serializeCipher(updated, true));
  });

  app.put('/api/ciphers/restore', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const body = (await c.req.json()) as { ids?: string[] };
    const idSet = new Set(body.ids ?? []);
    const ciphers = await storage.listCiphers(user.id);
    const nowIso = new Date().toISOString();
    const updates = ciphers
      .filter((item) => idSet.has(item.id))
      .map((item) => ({ ...item, deletedDate: null, revisionDate: nowIso }));
    if (updates.length > 0) {
      await storage.upsertCiphers(updates);
      await bumpUserRevision(storage, kv, user);
    }
    return c.json({
      data: updates.map((item) => serializeCipher(item, true)),
      object: 'list',
      continuationToken: null,
    });
  });

  // Permanent Delete
  async function deleteSingleCipher(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const id = c.req.param('id');
    if (!id) return c.json(bwError('Missing cipher id'), 400);

    const owned = await storage.listCiphers(user.id);
    if (!owned.some((item) => item.id === id)) {
      return c.json(bwError('Cipher not found'), 404);
    }

    await storage.deleteCiphers(user.id, [id]);
    await bumpUserRevision(storage, kv, user);
    return c.json({});
  }

  app.delete('/api/ciphers/:id', requireAuth, deleteSingleCipher);
  app.post('/api/ciphers/:id/delete', requireAuth, deleteSingleCipher);

  async function deleteManyCiphers(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const body = (await c.req.json()) as { ids?: string[] };
    const ids = body.ids ?? [];
    if (ids.length > 0) {
      await storage.deleteCiphers(user.id, ids);
      await bumpUserRevision(storage, kv, user);
    }
    return c.json({});
  }

  app.delete('/api/ciphers', requireAuth, deleteManyCiphers);
  app.post('/api/ciphers/delete', requireAuth, deleteManyCiphers);

  // Move ciphers to folder
  async function moveCiphers(c: Context<{
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore; auth: AuthVars };
  }>) {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const body = (await c.req.json()) as { ids?: string[]; folderId?: string | null };
    const idSet = new Set(body.ids ?? []);
    const ciphers = await storage.listCiphers(user.id);
    const nowIso = new Date().toISOString();
    const updates = ciphers
      .filter((item) => idSet.has(item.id))
      .map((item) => ({
        ...item,
        folderId: body.folderId ?? null,
        revisionDate: nowIso,
      }));
    if (updates.length > 0) {
      await storage.upsertCiphers(updates);
      await bumpUserRevision(storage, kv, user);
    }
    return c.json({});
  }

  app.put('/api/ciphers/move', requireAuth, moveCiphers);
  app.post('/api/ciphers/move', requireAuth, moveCiphers);

  // Bulk Import
  app.post('/api/ciphers/import', requireAuth, async (c) => {
    const { user, storage } = c.get('auth');
    const kv = c.get('kv');
    const body = (await c.req.json()) as {
      folders?: Array<{ id?: string; name?: string }>;
      ciphers?: Array<Record<string, unknown>>;
      folderRelationships?: Array<{ key: number; value: number }>;
    };

    const createdFolders: BwFolderRecord[] = [];
    for (const f of body.folders ?? []) {
      if (!f.name) continue;
      const folder: BwFolderRecord = {
        id: generateUuid(),
        userId: user.id,
        name: f.name,
        revisionDate: new Date().toISOString(),
      };
      await storage.upsertFolder(folder);
      createdFolders.push(folder);
    }

    const folderRelMap = new Map<number, string>();
    for (const rel of body.folderRelationships ?? []) {
      const targetFolder = createdFolders[rel.value];
      if (targetFolder) {
        folderRelMap.set(rel.key, targetFolder.id);
      }
    }

    const createdCiphers: BwCipherRecord[] = [];
    (body.ciphers ?? []).forEach((rawCipher, idx) => {
      const mappedFolderId = folderRelMap.get(idx);
      const cipher = buildCipherFromPayload(user.id, {
        ...rawCipher,
        ...(mappedFolderId ? { folderId: mappedFolderId } : {}),
      });
      createdCiphers.push(cipher);
    });

    if (createdCiphers.length > 0) {
      await storage.upsertCiphers(createdCiphers);
    }
    await bumpUserRevision(storage, kv, user);
    return c.json({});
  });

  // Audit logs
  app.get('/api/audit', requireAuth, async (c) => {
    const { storage } = c.get('auth');
    const limitParam = Number(c.req.query('limit') ?? '50');
    const limit = Number.isFinite(limitParam)
      ? Math.min(200, Math.max(1, Math.floor(limitParam)))
      : 50;
    const entries = await storage.listAuditLogs(limit);
    return c.json({ entries });
  });

  return app;
}
