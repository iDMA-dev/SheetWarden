import type { Context, Hono } from 'hono';
import {
  decryptAtRest,
  encryptAtRest,
  generateRandomToken,
  sha256Hex,
} from '../security/crypto.js';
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
import type {
  BitwardenWorkerEnv,
  KVStore,
  OAuthStateRecord,
  PortalSessionRecord,
  RegistrationCodeRecord,
  UserStorageBinding,
} from '../types.js';
import { renderPortalHtml } from './ui.js';

const PORTAL_COOKIE_NAME = 'hugo_portal_sid';
const PORTAL_SESSION_TTL_SEC = 3600;
const OAUTH_STATE_TTL_SEC = 600;
const REG_CODE_TTL_SEC = 5 * 60;
const REG_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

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
  const ip =
    c.req.header('CF-Connecting-IP')?.trim() ||
    c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ||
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

function buildCookieHeader(value: string, maxAge: number, isHttps: boolean): string {
  const parts = [
    `${PORTAL_COOKIE_NAME}=${encodeURIComponent(value)}`,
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

function oauthRefreshAad(email: string): string {
  return `hugo-bw:oauth-rt:v1:${email}`;
}

function oauthClientSecretAad(email: string): string {
  return `hugo-bw:oauth-cs:v1:${email}`;
}

function oauthStateSecretAad(state: string): string {
  return `hugo-bw:oauth-state-cs:v1:${state}`;
}

export function normalizeRegistrationCode(raw: string): string {
  return raw.trim().toUpperCase().replace(/[\s-]+/g, '');
}

function registrationCodeKey(email: string): string {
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
  serverEncKey: string,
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
  serverEncKey: string,
  email: string,
): Promise<{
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
  );
  return {
    code,
    codeHash: rec.codeHash,
    ipHash: rec.ipHash ?? null,
    expiresAt: rec.expiresAt,
  };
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
): Promise<{ clientId: string; clientSecret: string; mode: 'byo' | 'server' }> {
  if (record.oauthClientId && record.encryptedOAuthClientSecret) {
    const clientSecret = await decryptAtRest(
      env.SERVER_ENC_KEY,
      record.encryptedOAuthClientSecret,
      oauthClientSecretAad(record.email.trim().toLowerCase()),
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
  await kv.put(
    `bw:binding:email:${normalized}`,
    JSON.stringify({ ...binding, email: normalized }),
  );
  if (binding.userId) {
    await kv.put(`bw:binding:uid:${binding.userId}`, normalized);
  }
}

export async function resolveEmailByUserId(
  kv: KVStore,
  userId: string,
): Promise<string | null> {
  return kv.get(`bw:binding:uid:${userId}`);
}

interface GoogleErrorPayload {
  error?: {
    code?: number;
    message?: string;
    status?: string;
    details?: Array<{
      reason?: string;
      metadata?: { service?: string };
    }>;
  } | string;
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
  status: 400 | 401 | 403 | 502 | 500;
  message: string;
} {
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
    const detail = rawDetail.replace(/\s+/g, ' ').trim().slice(0, 260);
    const status: 400 | 401 | 403 | 502 =
      code === 401 ? 401 : code === 403 ? 403 : code === 400 || code === 404 ? 400 : 502;
    return {
      status,
      message: detail ? `Google API error (${code}): ${detail}` : `Google API error (${code})`,
    };
  }

  return { status: 500, message: 'Internal server error' };
}

export function registerPortalRoutes<
  Env extends {
    Bindings: BitwardenWorkerEnv;
    Variables: { kv: KVStore };
  },
>(
  app: Hono<Env>,
  options: { fetchImpl?: typeof fetch } = {},
) {
  const rawFetch = options.fetchImpl;
  const fetchFn: typeof fetch =
    !rawFetch || rawFetch === globalThis.fetch
      ? (input, init) => globalThis.fetch(input, init)
      : (input, init) => rawFetch(input, init);

  async function requirePortalSession(
    c: Context<Env>,
  ): Promise<{ session: PortalSessionRecord; accessToken: string } | Response> {
    const cookies = parseCookieHeader(c.req.header('Cookie'));
    const sid = cookies[PORTAL_COOKIE_NAME];
    if (!sid) {
      return c.json({ error: 'Not authenticated' }, 401);
    }
    const kv = c.get('kv');
    const raw = await kv.get(`bw:portal:sid:${sid}`);
    if (!raw) {
      return c.json({ error: 'Portal session expired' }, 401);
    }
    const session = JSON.parse(raw) as PortalSessionRecord;
    const refreshToken = await decryptAtRest(
      c.env.SERVER_ENC_KEY,
      session.encryptedRefreshToken,
      oauthRefreshAad(session.email),
    );
    const { clientId, clientSecret } = await resolveUserOAuthCredentials(c.env, session);
    const tokenRes = await refreshGoogleAccessToken({
      refreshToken,
      clientId,
      clientSecret,
      fetchImpl: fetchFn,
    });
    return { session, accessToken: tokenRes.accessToken };
  }

  app.get('/', (c) => {
    c.header('Content-Type', 'text/html; charset=utf-8');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
    return c.body(renderPortalHtml());
  });

  app.post('/portal/auth/google/start', async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      clientId?: string;
      clientSecret?: string;
    };
    const clientId = (body.clientId ?? '').trim();
    const clientSecret = (body.clientSecret ?? '').trim();
    if (
      !clientId ||
      /\s/.test(clientId) ||
      clientId.length < 10 ||
      clientId.length > 256
    ) {
      return c.json(
        { error: 'Google OAuth Client ID không hợp lệ (10–256 ký tự, không khoảng trắng).' },
        400,
      );
    }
    if (
      !clientSecret ||
      /\s/.test(clientSecret) ||
      clientSecret.length < 8 ||
      clientSecret.length > 256
    ) {
      return c.json(
        { error: 'Google OAuth Client Secret không hợp lệ (8–256 ký tự, không khoảng trắng).' },
        400,
      );
    }

    const kv = c.get('kv');
    const state = generateRandomToken(24);
    const encryptedOAuthClientSecret = await encryptAtRest(
      c.env.SERVER_ENC_KEY,
      clientSecret,
      oauthStateSecretAad(state),
    );
    const stateRec: OAuthStateRecord = {
      mode: 'byo',
      oauthClientId: clientId,
      encryptedOAuthClientSecret,
      createdAt: Date.now(),
    };
    await kv.put(`bw:oauth:state:${state}`, JSON.stringify(stateRec), {
      expirationTtl: OAUTH_STATE_TTL_SEC,
    });

    const url = new URL(c.req.url);
    const redirectUri = `${url.protocol}//${url.host}/portal/auth/google/callback`;
    return c.json({
      authUrl: buildGoogleAuthUrl({ clientId, redirectUri, state }),
    });
  });

  app.get('/portal/auth/google', async (c) => {
    const clientId = c.env.GOOGLE_OAUTH_CLIENT_ID;
    const clientSecret = c.env.GOOGLE_OAUTH_CLIENT_SECRET;
    if (!clientId || !clientSecret) {
      return c.redirect(
        '/?error=' +
          encodeURIComponent(
            'Server chưa bật OAuth dùng chung — vui lòng nhập Google OAuth Client ID & Secret của riêng bạn ở form bên dưới.',
          ),
      );
    }

    const kv = c.get('kv');
    const state = generateRandomToken(24);
    const stateRec: OAuthStateRecord = {
      mode: 'server',
      createdAt: Date.now(),
    };
    await kv.put(`bw:oauth:state:${state}`, JSON.stringify(stateRec), {
      expirationTtl: OAUTH_STATE_TTL_SEC,
    });

    const url = new URL(c.req.url);
    const redirectUri = `${url.protocol}//${url.host}/portal/auth/google/callback`;
    return c.redirect(buildGoogleAuthUrl({ clientId, redirectUri, state }));
  });

  app.get('/portal/auth/google/callback', async (c) => {
    const code = c.req.query('code');
    const state = c.req.query('state');
    const oauthErr = c.req.query('error');
    if (oauthErr) {
      return c.redirect('/?error=' + encodeURIComponent(`Google OAuth error: ${oauthErr}`));
    }
    if (!code || !state) {
      return c.redirect('/?error=' + encodeURIComponent('Thiếu code hoặc state OAuth.'));
    }

    const kv = c.get('kv');
    const stateKey = `bw:oauth:state:${state}`;
    const validStateRaw = await kv.get(stateKey);
    if (!validStateRaw) {
      return c.redirect('/?error=' + encodeURIComponent('OAuth state không hợp lệ hoặc đã hết hạn.'));
    }
    await kv.delete(stateKey);

    let stateRec: OAuthStateRecord = { mode: 'server', createdAt: 0 };
    if (validStateRaw !== '1') {
      try {
        stateRec = JSON.parse(validStateRaw) as OAuthStateRecord;
      } catch {
        return c.redirect('/?error=' + encodeURIComponent('OAuth state bị hỏng.'));
      }
    }

    let clientId = c.env.GOOGLE_OAUTH_CLIENT_ID ?? '';
    let clientSecret = c.env.GOOGLE_OAUTH_CLIENT_SECRET ?? '';
    if (stateRec.mode === 'byo') {
      if (!stateRec.oauthClientId || !stateRec.encryptedOAuthClientSecret) {
        return c.redirect('/?error=' + encodeURIComponent('Thiếu thông tin BYO OAuth Client trong state.'));
      }
      clientId = stateRec.oauthClientId;
      clientSecret = await decryptAtRest(
        c.env.SERVER_ENC_KEY,
        stateRec.encryptedOAuthClientSecret,
        oauthStateSecretAad(state),
      );
    }

    const reqUrl = new URL(c.req.url);
    const redirectUri = `${reqUrl.protocol}//${reqUrl.host}/portal/auth/google/callback`;

    let exchanged: Awaited<ReturnType<typeof exchangeGoogleAuthCode>>;
    try {
      exchanged = await exchangeGoogleAuthCode({
        code,
        redirectUri,
        clientId,
        clientSecret,
        fetchImpl: fetchFn,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'OAuth exchange failed';
      return c.redirect('/?error=' + encodeURIComponent(msg));
    }

    if (!isEmailAllowedForPortal(exchanged.email, c.env)) {
      return c.redirect(
        '/?error=' + encodeURIComponent('Email này không nằm trong danh sách được phép truy cập.'),
      );
    }

    const existingBinding = await getUserStorageBinding(kv, exchanged.email);
    const nextOAuthClientId = stateRec.mode === 'byo' ? clientId : undefined;
    const sameOAuthClient =
      existingBinding !== null &&
      (existingBinding.oauthClientId ?? '') === (nextOAuthClientId ?? '');

    let encryptedRefreshToken = sameOAuthClient
      ? existingBinding.encryptedRefreshToken
      : undefined;
    if (exchanged.refreshToken) {
      encryptedRefreshToken = await encryptAtRest(
        c.env.SERVER_ENC_KEY,
        exchanged.refreshToken,
        oauthRefreshAad(exchanged.email),
      );
    }

    if (!encryptedRefreshToken) {
      return c.redirect(
        '/?error=' +
          encodeURIComponent(
            'Google không cấp refresh_token. Hãy thu hồi quyền app trong Google Account rồi đăng nhập lại.',
          ),
      );
    }

    const encryptedOAuthClientSecret =
      stateRec.mode === 'byo'
        ? await encryptAtRest(
            c.env.SERVER_ENC_KEY,
            clientSecret,
            oauthClientSecretAad(exchanged.email),
          )
        : undefined;

    // Update stored binding's refresh token / OAuth client credentials if re-authenticated
    if (existingBinding && exchanged.refreshToken) {
      await saveUserStorageBinding(kv, {
        ...existingBinding,
        oauthClientId: nextOAuthClientId,
        encryptedOAuthClientSecret,
        encryptedRefreshToken,
        updatedAt: new Date().toISOString(),
      });
    }

    const sid = generateRandomToken(24);
    const now = Date.now();
    const session: PortalSessionRecord = {
      sessionId: sid,
      email: exchanged.email,
      oauthClientId: nextOAuthClientId,
      encryptedOAuthClientSecret,
      encryptedRefreshToken,
      createdAt: now,
      expiresAt: now + PORTAL_SESSION_TTL_SEC * 1000,
    };
    await kv.put(`bw:portal:sid:${sid}`, JSON.stringify(session), {
      expirationTtl: PORTAL_SESSION_TTL_SEC,
    });

    c.header(
      'Set-Cookie',
      buildCookieHeader(sid, PORTAL_SESSION_TTL_SEC, reqUrl.protocol === 'https:'),
    );
    return c.redirect('/');
  });

  app.get('/portal/api/me', async (c) => {
    const serverOAuthEnabled = Boolean(
      c.env.GOOGLE_OAUTH_CLIENT_ID && c.env.GOOGLE_OAUTH_CLIENT_SECRET,
    );
    const backupServerUrl = c.env.BACKUP_SERVER_URL?.trim() || null;

    const cookies = parseCookieHeader(c.req.header('Cookie'));
    const sid = cookies[PORTAL_COOKIE_NAME];
    if (!sid) {
      return c.json({
        authenticated: false,
        serverOAuthEnabled,
        backupServerUrl,
      });
    }
    const kv = c.get('kv');
    const raw = await kv.get(`bw:portal:sid:${sid}`);
    if (!raw) {
      return c.json({
        authenticated: false,
        serverOAuthEnabled,
        backupServerUrl,
      });
    }
    const session = JSON.parse(raw) as PortalSessionRecord;
    const binding = await getUserStorageBinding(kv, session.email);

    // Strip encryptedRefreshToken and encryptedOAuthClientSecret before returning to frontend!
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
          c.env.SERVER_ENC_KEY,
          session.email,
        );
        registration = {
          registered: false,
          code: active?.code ?? null,
          expiresAt: active?.expiresAt ?? null,
        };
      }
    }

    return c.json({
      authenticated: true,
      email: session.email,
      oauthMode,
      oauthClientIdPreview,
      serverOAuthEnabled,
      backupServerUrl,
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
    const auth = await requirePortalSession(c);
    if (auth instanceof Response) return auth;
    const folders = await listDriveFolders(auth.accessToken, fetchFn);
    return c.json({ folders });
  });

  app.get('/portal/api/drive/sheets', async (c) => {
    const auth = await requirePortalSession(c);
    if (auth instanceof Response) return auth;
    const sheets = await listDriveSpreadsheets(auth.accessToken, fetchFn);
    return c.json({ sheets });
  });

  app.post('/portal/api/drive/create-vault', async (c) => {
    const auth = await requirePortalSession(c);
    if (auth instanceof Response) return auth;
    const kv = c.get('kv');

    const body = (await c.req.json().catch(() => ({}))) as {
      folderId?: string;
      folderName?: string;
      sheetName?: string;
    };

    let targetFolderId = body.folderId?.trim() || undefined;
    let targetFolderName: string | undefined;

    if (targetFolderId) {
      const folderMeta = await getDriveFileMetadata(
        auth.accessToken,
        targetFolderId,
        fetchFn,
      );
      targetFolderName = folderMeta.name;
    } else if (body.folderName?.trim()) {
      const createdFolder = await createDriveFolder(
        auth.accessToken,
        body.folderName.trim(),
        undefined,
        fetchFn,
      );
      targetFolderId = createdFolder.id;
      targetFolderName = createdFolder.name;
    }

    const sheetTitle = body.sheetName?.trim() || 'Bitwarden_Vault';
    const createdSheet = await createDriveSpreadsheet(
      auth.accessToken,
      sheetTitle,
      targetFolderId,
      fetchFn,
    );

    const refreshToken = await decryptAtRest(
      c.env.SERVER_ENC_KEY,
      auth.session.encryptedRefreshToken,
      oauthRefreshAad(auth.session.email),
    );
    const encKey =
      c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? c.env.SERVER_ENC_KEY : undefined;
    const oauth = await resolveUserOAuthCredentials(c.env, auth.session);

    const adapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'oauth-refresh',
      oauthClientId: oauth.clientId,
      oauthClientSecret: oauth.clientSecret,
      refreshToken,
      userEmail: auth.session.email,
      spreadsheetId: createdSheet.id,
      kv,
      serverEncKey: encKey,
      fetchImpl: fetchFn,
    });
    await adapter.ensureSchema();

    const existing = await getUserStorageBinding(kv, auth.session.email);
    const nowIso = new Date().toISOString();
    const binding: UserStorageBinding = {
      email: auth.session.email,
      userId: existing?.userId,
      provider: 'google-oauth',
      spreadsheetId: createdSheet.id,
      spreadsheetName: createdSheet.name,
      folderId: targetFolderId,
      folderName: targetFolderName,
      oauthClientId: auth.session.oauthClientId,
      encryptedOAuthClientSecret: auth.session.encryptedOAuthClientSecret,
      encryptedRefreshToken: auth.session.encryptedRefreshToken,
      createdAt: existing?.createdAt ?? nowIso,
      updatedAt: nowIso,
    };
    await saveUserStorageBinding(kv, binding);

    const registration = binding.userId
      ? { registered: true, code: null, expiresAt: null }
      : {
          registered: false,
          ...(await issueRegistrationCode(
            kv,
            c.env.SERVER_ENC_KEY,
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
  });

  app.post('/portal/api/drive/select-sheet', async (c) => {
    const auth = await requirePortalSession(c);
    if (auth instanceof Response) return auth;
    const kv = c.get('kv');

    const body = (await c.req.json().catch(() => ({}))) as {
      spreadsheetId?: string;
    };
    const spreadsheetId = body.spreadsheetId?.trim();
    if (!spreadsheetId) {
      return c.json({ error: 'spreadsheetId is required' }, 400);
    }

    const meta = await getDriveFileMetadata(auth.accessToken, spreadsheetId, fetchFn);
    if (meta.mimeType !== DRIVE_SHEET_MIME) {
      return c.json({ error: 'Selected file is not a Google Spreadsheet' }, 400);
    }

    let folderId: string | undefined;
    let folderName: string | undefined;
    if (meta.parents && meta.parents.length > 0) {
      folderId = meta.parents[0];
      try {
        const parentMeta = await getDriveFileMetadata(
          auth.accessToken,
          folderId!,
          fetchFn,
        );
        folderName = parentMeta.name;
      } catch {
        // Parent folder metadata may not be shared under drive.file scope
      }
    }

    const refreshToken = await decryptAtRest(
      c.env.SERVER_ENC_KEY,
      auth.session.encryptedRefreshToken,
      oauthRefreshAad(auth.session.email),
    );
    const encKey =
      c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? c.env.SERVER_ENC_KEY : undefined;
    const oauth = await resolveUserOAuthCredentials(c.env, auth.session);

    const adapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'oauth-refresh',
      oauthClientId: oauth.clientId,
      oauthClientSecret: oauth.clientSecret,
      refreshToken,
      userEmail: auth.session.email,
      spreadsheetId: meta.id,
      kv,
      serverEncKey: encKey,
      fetchImpl: fetchFn,
    });
    await adapter.ensureSchema();
    const existingUser = await adapter.getUserByEmail(auth.session.email);

    const existing = await getUserStorageBinding(kv, auth.session.email);
    const nowIso = new Date().toISOString();
    const binding: UserStorageBinding = {
      email: auth.session.email,
      userId: existingUser?.id ?? existing?.userId,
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

    const registration = binding.userId
      ? { registered: true, code: null, expiresAt: null }
      : {
          registered: false,
          ...(await issueRegistrationCode(
            kv,
            c.env.SERVER_ENC_KEY,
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
  });

  app.post('/portal/api/registration-code', async (c) => {
    const auth = await requirePortalSession(c);
    if (auth instanceof Response) return auth;
    const kv = c.get('kv');
    const binding = await getUserStorageBinding(kv, auth.session.email);
    if (!binding) {
      return c.json({ error: 'Connect a Google Sheet first.' }, 400);
    }
    if (binding.userId) {
      return c.json(
        { error: 'Bitwarden account is already registered for this email.' },
        409,
      );
    }
    const reg = await issueRegistrationCode(
      kv,
      c.env.SERVER_ENC_KEY,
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
    const auth = await requirePortalSession(c);
    if (auth instanceof Response) return auth;
    const kv = c.get('kv');
    const binding = await getUserStorageBinding(kv, auth.session.email);
    if (!binding) {
      return c.json({ error: 'Connect a Google Sheet first.' }, 400);
    }

    const encryptedRt = binding.encryptedRefreshToken ?? auth.session.encryptedRefreshToken;
    const refreshToken = await decryptAtRest(
      c.env.SERVER_ENC_KEY,
      encryptedRt,
      oauthRefreshAad(auth.session.email),
    );
    const encKey =
      c.env.ENCRYPT_SHEET_AT_REST !== 'false' ? c.env.SERVER_ENC_KEY : undefined;
    const oauth = await resolveUserOAuthCredentials(
      c.env,
      binding.oauthClientId ? binding : auth.session,
    );

    const adapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'oauth-refresh',
      oauthClientId: oauth.clientId,
      oauthClientSecret: oauth.clientSecret,
      refreshToken,
      userEmail: auth.session.email,
      spreadsheetId: binding.spreadsheetId,
      kv,
      serverEncKey: encKey,
      fetchImpl: fetchFn,
    });
    await adapter.ensureSchema();
    const user = await adapter.getUserByEmail(auth.session.email);

    c.header('Cache-Control', 'no-store');
    return c.json({
      registered: Boolean(user),
      hint: user?.masterPasswordHint ?? null,
    });
  });

  app.post('/portal/api/disconnect', async (c) => {
    const cookies = parseCookieHeader(c.req.header('Cookie'));
    const sid = cookies[PORTAL_COOKIE_NAME];
    const kv = c.get('kv');
    if (sid) {
      const raw = await kv.get(`bw:portal:sid:${sid}`);
      if (raw) {
        const session = JSON.parse(raw) as PortalSessionRecord;
        const binding = await getUserStorageBinding(kv, session.email);
        try {
          const rt = await decryptAtRest(
            c.env.SERVER_ENC_KEY,
            session.encryptedRefreshToken,
            oauthRefreshAad(session.email),
          );
          await revokeGoogleToken(rt, fetchFn);
        } catch {
          // ignore revoke failures
        }
        await kv.delete(`bw:binding:email:${session.email}`);
        if (binding?.userId) {
          await kv.delete(`bw:binding:uid:${binding.userId}`);
        }
        await kv.delete(`bw:google:at:${session.email}`);
        await deleteRegistrationCode(kv, session.email);
      }
      await kv.delete(`bw:portal:sid:${sid}`);
    }
    const reqUrl = new URL(c.req.url);
    c.header('Set-Cookie', buildCookieHeader('', 0, reqUrl.protocol === 'https:'));
    return c.json({ ok: true });
  });

  app.post('/portal/api/logout', async (c) => {
    const cookies = parseCookieHeader(c.req.header('Cookie'));
    const sid = cookies[PORTAL_COOKIE_NAME];
    if (sid) {
      await c.get('kv').delete(`bw:portal:sid:${sid}`);
    }
    const reqUrl = new URL(c.req.url);
    c.header('Set-Cookie', buildCookieHeader('', 0, reqUrl.protocol === 'https:'));
    return c.json({ ok: true });
  });
}
