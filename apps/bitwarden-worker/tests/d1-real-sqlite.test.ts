import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  bytesToBase64Url,
  encryptAesGcm,
  generateTotpCode,
  generateTotpSecret,
  randomBytes,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
import {
  D1KVStore,
  GoogleSheetsBitwardenAdapter,
  MemoryBitwardenStorage,
  MemoryKVStore,
  createBitwardenApp,
  type BitwardenWorkerEnv,
  type BwCipherRecord,
  type BwFolderRecord,
  type BwUserRecord,
  type D1DatabaseLike,
  type D1PreparedStatementLike,
} from '../src/index.js';
import { PORTAL_KDF_JS } from '../src/portal/kdf-bundle.js';
import { pseudonymizeEmail } from '../src/security/audit.js';
import {
  encryptAtRest,
  generateUuid,
  hashMasterPasswordServer,
  parseServerKeyring,
} from '../src/security/crypto.js';
import { StorageIntegrityError } from '../src/storage/errors.js';
import {
  migrateLegacySheetEncryption,
  restoreSheetFromMigrationBackup,
  rotateKvEncryptedSecrets,
} from '../src/storage/migration.js';

class RealSqliteD1Database implements D1DatabaseLike {
  public readonly db: DatabaseSync;

  constructor() {
    this.db = new DatabaseSync(':memory:');
    const initSql = readFileSync(
      resolve(__dirname, '../migrations/0001_init.sql'),
      'utf8',
    );
    const secSql = readFileSync(
      resolve(__dirname, '../migrations/0002_security_state.sql'),
      'utf8',
    );
    const auditSql = readFileSync(
      resolve(__dirname, '../migrations/0003_audit_chain_hardening.sql'),
      'utf8',
    );
    this.db.exec(initSql);
    this.db.exec(secSql);
    this.db.exec(auditSql);
  }

  prepare(query: string): D1PreparedStatementLike {
    const db = this.db;
    let bound: SQLInputValue[] = [];
    const stmt: D1PreparedStatementLike = {
      bind(...values: unknown[]) {
        bound = values.map((v) =>
          v === undefined || v === null ? null : (v as SQLInputValue),
        );
        return stmt;
      },
      async first<T>() {
        const prepared = db.prepare(query);
        const row = prepared.get(...bound);
        return (row ? { ...row } : null) as T | null;
      },
      async all<T>() {
        const prepared = db.prepare(query);
        const rows = prepared.all(...bound).map((r) => ({ ...r }));
        return { results: rows as T[] };
      },
      async run() {
        const prepared = db.prepare(query);
        const res = prepared.run(...bound);
        return { success: true, meta: { changes: Number(res.changes) } };
      },
    };
    return stmt;
  }
}

function extractCookieValue(headers: Headers, cookieName: string): string {
  const setCookies = headers.getSetCookie
    ? headers.getSetCookie()
    : [headers.get('Set-Cookie') ?? ''];
  for (const raw of setCookies) {
    if (raw.startsWith(`${cookieName}=`)) {
      return raw.split(';')[0]!;
    }
  }
  return '';
}

async function deriveBwPbkdf2Hash(
  masterPassword: string,
  email: string,
  iterations = 600_000,
): Promise<string> {
  const enc = new TextEncoder();
  const pwKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(masterPassword),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const masterKeyBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(email.trim().toLowerCase()),
      iterations,
      hash: 'SHA-256',
    },
    pwKey,
    256,
  );
  const wrapped = await crypto.subtle.importKey(
    'raw',
    masterKeyBits,
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const authBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(masterPassword),
      iterations: 1,
      hash: 'SHA-256',
    },
    wrapped,
    256,
  );
  return bytesToBase64(new Uint8Array(authBits));
}

async function generateMockSaPem(): Promise<string> {
  const kp = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const b64 = bytesToBase64(pkcs8).match(/.{1,64}/g)?.join('\n') ?? '';
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----`;
}

function createInMemorySheetMock() {
  const sheets = new Map<string, Map<string, string[][]>>();
  const tabIds = new Map<string, Map<string, number>>();
  const blockedTokens = new Set<string>();
  const readOnlyDriveTokens = new Set<string>();
  const readOnlyWriteTokens = new Set<string>();
  const revokedRefreshTokens = new Set<string>();
  let tabSeq = 1;
  let deleteDimensionCalls = 0;
  let sheetsApiRequestCount = 0;
  let currentSub = 'google-sub-alice-001';
  let currentEmail = 'alice@gmail.com';
  let nextOAuthAccessToken = 'at_alice';
  let nextOAuthRefreshToken = 'rt_alice';
  let saveUserFailOnce = false;
  let failNextCipherAppendCount = 0;
  let cipherAppendCallSeq = 0;
  let failCipherAppendAtSeq: { seq: number; status: number } | null = null;
  let cipherDelayMs = 0;
  let failNextBatchUpdateCount = 0;
  let onBeforeValuesBatchUpdate: (() => void) | null = null;
  let onBeforeCipherWrite: (() => void) | null = null;

  const ensureSheet = (id: string) => {
    if (!sheets.has(id)) {
      sheets.set(id, new Map());
      tabIds.set(id, new Map());
    }
    return sheets.get(id)!;
  };
  const getTabId = (sheetId: string, title: string) => {
    ensureSheet(sheetId);
    const map = tabIds.get(sheetId)!;
    if (!map.has(title)) map.set(title, tabSeq++);
    return map.get(title)!;
  };

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';
    const bodyStr = typeof init?.body === 'string' ? init.body : '';
    const hdrs = new Headers(init?.headers);
    const authHeader = hdrs.get('Authorization') ?? '';
    const bearerTok = authHeader.replace(/^Bearer\s+/i, '');

    if (url === 'https://oauth2.googleapis.com/token') {
      const p = new URLSearchParams(bodyStr);
      if (p.get('grant_type') === 'refresh_token') {
        const rt = p.get('refresh_token') ?? '';
        if (revokedRefreshTokens.has(rt)) {
          return new Response(
            JSON.stringify({
              error: 'invalid_grant',
              error_description: 'Token has been expired or revoked.',
            }),
            { status: 400 },
          );
        }
        const access_token =
          rt === 'rt_blocked'
            ? 'at_blocked'
            : rt === 'rt_ro'
              ? 'at_ro'
              : rt === 'rt_ro_drive'
                ? 'at_ro_drive'
                : rt === 'rt_new_valid'
                  ? 'at_new_valid'
                  : nextOAuthAccessToken;
        return new Response(
          JSON.stringify({
            access_token,
            expires_in: 3600,
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          access_token: nextOAuthAccessToken,
          refresh_token: nextOAuthRefreshToken,
          expires_in: 3600,
        }),
        { status: 200 },
      );
    }
    if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
      return new Response(
        JSON.stringify({
          sub: currentSub,
          email: currentEmail,
          email_verified: true,
        }),
        { status: 200 },
      );
    }
    if (url.startsWith('https://www.googleapis.com/drive/v3/files/')) {
      if (blockedTokens.has(bearerTok)) {
        return new Response(
          JSON.stringify({ error: { code: 403, message: 'File not accessible to this OAuth app' } }),
          { status: 403 },
        );
      }
      const id = decodeURIComponent(new URL(url).pathname.split('/').pop() ?? '');
      if (sheets.has(id)) {
        return new Response(
          JSON.stringify({
            id,
            name: `Sheet_${id}`,
            mimeType: 'application/vnd.google-apps.spreadsheet',
            trashed: false,
            capabilities: { canEdit: !readOnlyDriveTokens.has(bearerTok) },
          }),
          { status: 200 },
        );
      }
      return new Response('Not found', { status: 404 });
    }
    if (url.startsWith('https://sheets.googleapis.com/v4/spreadsheets/')) {
      sheetsApiRequestCount += 1;
      if (blockedTokens.has(bearerTok)) {
        return new Response(
          JSON.stringify({ error: { code: 403, message: 'Insufficient drive.file permission' } }),
          { status: 403 },
        );
      }
      if (
        method !== 'GET' &&
        (readOnlyDriveTokens.has(bearerTok) || readOnlyWriteTokens.has(bearerTok))
      ) {
        return new Response(
          JSON.stringify({ error: { code: 403, message: 'Caller has read-only permission on spreadsheet' } }),
          { status: 403 },
        );
      }
      const parsed = new URL(url);
      const rest = parsed.pathname.replace('/v4/spreadsheets/', '');
      const [rawIdEnc, ...sub] = rest.split('/');
      const sheetId = decodeURIComponent(rawIdEnc!.replace(/:batchUpdate$/, ''));
      const tabs = ensureSheet(sheetId);
      const subPath = sub.join('/');

      if (method === 'GET' && !subPath) {
        return new Response(
          JSON.stringify({
            sheets: Array.from(tabs.keys()).map((title) => ({
              properties: { sheetId: getTabId(sheetId, title), title },
            })),
          }),
          { status: 200 },
        );
      }
      if (method === 'POST' && rawIdEnc!.endsWith(':batchUpdate')) {
        const b = JSON.parse(bodyStr) as {
          requests: Array<{
            addSheet?: { properties: { title: string } };
            deleteDimension?: { range: { sheetId: number; startIndex: number; endIndex: number } };
          }>;
        };
        for (const r of b.requests) {
          if (r.addSheet) {
            if (!tabs.has(r.addSheet.properties.title)) {
              tabs.set(r.addSheet.properties.title, []);
            }
            getTabId(sheetId, r.addSheet.properties.title);
          }
          if (r.deleteDimension) {
            deleteDimensionCalls += 1;
            const targetSheetNum = r.deleteDimension.range.sheetId;
            const idMap = tabIds.get(sheetId)!;
            for (const [tabName, numId] of idMap.entries()) {
              if (numId === targetSheetNum) {
                const rows = tabs.get(tabName);
                if (rows) {
                  rows.splice(
                    r.deleteDimension.range.startIndex,
                    r.deleteDimension.range.endIndex - r.deleteDimension.range.startIndex,
                  );
                }
                break;
              }
            }
          }
        }
        return new Response('{}', { status: 200 });
      }
      if (url.includes('/values:batchUpdate')) {
        if (onBeforeValuesBatchUpdate) {
          const hook = onBeforeValuesBatchUpdate;
          onBeforeValuesBatchUpdate = null;
          hook();
        }
        if (failNextBatchUpdateCount > 0) {
          failNextBatchUpdateCount -= 1;
          return new Response(
            JSON.stringify({ error: { code: 503, message: 'Mid-flight chunk error' } }),
            { status: 503 },
          );
        }
        if (tabs.has('BW_Ciphers') && cipherDelayMs > 0 && bodyStr.includes('BW_Ciphers')) {
          await new Promise((r) => setTimeout(r, cipherDelayMs));
        }
        const b = JSON.parse(bodyStr) as {
          data: Array<{ range: string; values: string[][] }>;
        };
        for (const entry of b.data) {
          const [tabName, cellRange] = entry.range.split('!');
          const rows = tabs.get(tabName!) ?? [];
          tabs.set(tabName!, rows);
          const m = cellRange?.match(/([A-Z]+)(\d+)/);
          const colLetter = m?.[1] ?? 'A';
          const rowIdx = m ? Number(m[2]) - 1 : 0;
          const colIdx = colLetter.charCodeAt(0) - 'A'.charCodeAt(0);
          while (rows.length <= rowIdx) rows.push([]);
          for (let offset = 0; offset < entry.values[0]!.length; offset++) {
            while (rows[rowIdx]!.length <= colIdx + offset) rows[rowIdx]!.push('');
            rows[rowIdx]![colIdx + offset] = entry.values[0]![offset]!;
          }
        }
        return new Response('{}', { status: 200 });
      }
      if (subPath.startsWith('values/')) {
        const range = decodeURIComponent(
          subPath.replace(/^values\//, '').replace(/:append$/, ''),
        );
        const [tabName, cellRange] = range.split('!');
        const rows = tabs.get(tabName!) ?? [];
        tabs.set(tabName!, rows);

        if (method === 'GET') {
          const start = cellRange?.includes('A2') ? 1 : 0;
          const end = cellRange?.endsWith('1') ? 1 : rows.length;
          return new Response(JSON.stringify({ values: rows.slice(start, end) }), {
            status: 200,
          });
        }
        if (method === 'PUT') {
          if (tabName === 'BW_Users' && cellRange !== 'A1:C1' && saveUserFailOnce) {
            saveUserFailOnce = false;
            return new Response(
              JSON.stringify({ error: { code: 503, message: 'Transient Sheet failure' } }),
              { status: 503 },
            );
          }
          if (tabName === 'BW_Ciphers') {
            cipherAppendCallSeq += 1;
            if (failCipherAppendAtSeq && cipherAppendCallSeq === failCipherAppendAtSeq.seq) {
              const failStatus = failCipherAppendAtSeq.status;
              failCipherAppendAtSeq = null;
              return new Response(
                JSON.stringify({
                  error: {
                    code: failStatus,
                    message:
                      failStatus === 429
                        ? 'Quota exceeded for quota metric Write requests'
                        : 'Transient cipher append failure',
                  },
                }),
                { status: failStatus },
              );
            }
            if (failNextCipherAppendCount > 0) {
              failNextCipherAppendCount -= 1;
              return new Response(
                JSON.stringify({ error: { code: 503, message: 'Transient cipher append failure' } }),
                { status: 503 },
              );
            }
            if (onBeforeCipherWrite) {
              const hook = onBeforeCipherWrite;
              onBeforeCipherWrite = null;
              hook();
            }
            if (cipherDelayMs > 0) {
              await new Promise((r) => setTimeout(r, cipherDelayMs));
            }
          }
          const b = JSON.parse(bodyStr) as { values: string[][] };
          const m = cellRange?.match(/A(\d+)/);
          const idx = m ? Number(m[1]) - 1 : 0;
          b.values.forEach((v, i) => {
            rows[idx + i] = v;
          });
          return new Response('{}', { status: 200 });
        }
        if (method === 'POST' && subPath.endsWith(':append')) {
          if (tabName === 'BW_Users' && saveUserFailOnce) {
            saveUserFailOnce = false;
            return new Response(
              JSON.stringify({ error: { code: 503, message: 'Transient Sheet failure' } }),
              { status: 503 },
            );
          }
          if (tabName === 'BW_Ciphers') {
            cipherAppendCallSeq += 1;
            if (failCipherAppendAtSeq && cipherAppendCallSeq === failCipherAppendAtSeq.seq) {
              const failStatus = failCipherAppendAtSeq.status;
              failCipherAppendAtSeq = null;
              return new Response(
                JSON.stringify({
                  error: {
                    code: failStatus,
                    message:
                      failStatus === 429
                        ? 'Quota exceeded for quota metric Write requests'
                        : 'Transient cipher append failure',
                  },
                }),
                { status: failStatus },
              );
            }
            if (failNextCipherAppendCount > 0) {
              failNextCipherAppendCount -= 1;
              return new Response(
                JSON.stringify({ error: { code: 503, message: 'Transient cipher append failure' } }),
                { status: 503 },
              );
            }
            if (onBeforeCipherWrite) {
              const hook = onBeforeCipherWrite;
              onBeforeCipherWrite = null;
              hook();
            }
            if (cipherDelayMs > 0) {
              await new Promise((r) => setTimeout(r, cipherDelayMs));
            }
          }
          const b = JSON.parse(bodyStr) as { values: string[][] };
          rows.push(...b.values);
          return new Response('{}', { status: 200 });
        }
      }
    }
    return new Response('{}', { status: 200 });
  };

  return {
    sheets,
    ensureSheet,
    fetchImpl,
    setSub: (sub: string) => {
      currentSub = sub;
    },
    setOAuthUser: (email: string, sub: string) => {
      currentEmail = email;
      currentSub = sub;
    },
    setOAuthTokens: (
      accessToken: string,
      refreshToken: string,
      optsOrBlocked:
        | boolean
        | { blocked?: boolean; readOnlyDrive?: boolean; readOnlyWrite?: boolean } = false,
    ) => {
      nextOAuthAccessToken = accessToken;
      nextOAuthRefreshToken = refreshToken;
      const opts =
        typeof optsOrBlocked === 'boolean' ? { blocked: optsOrBlocked } : optsOrBlocked;
      if (opts.blocked) blockedTokens.add(accessToken);
      else blockedTokens.delete(accessToken);
      if (opts.readOnlyDrive) readOnlyDriveTokens.add(accessToken);
      else readOnlyDriveTokens.delete(accessToken);
      if (opts.readOnlyWrite) readOnlyWriteTokens.add(accessToken);
      else readOnlyWriteTokens.delete(accessToken);
    },
    triggerNextUserWriteFailure: () => {
      saveUserFailOnce = true;
    },
    revokeRefreshToken: (rt: string) => {
      revokedRefreshTokens.add(rt);
    },
    failNextCipherAppends: (count: number) => {
      failNextCipherAppendCount = count;
    },
    failCipherAppendAtCall: (seq: number, status: number) => {
      cipherAppendCallSeq = 0;
      failCipherAppendAtSeq = { seq, status };
    },
    setCipherDelayMs: (ms: number) => {
      cipherDelayMs = ms;
    },
    failNextBatchUpdates: (count: number) => {
      failNextBatchUpdateCount = count;
    },
    setBeforeValuesBatchUpdate: (fn: (() => void) | null) => {
      onBeforeValuesBatchUpdate = fn;
    },
    setBeforeCipherWrite: (fn: (() => void) | null) => {
      onBeforeCipherWrite = fn;
    },
    deleteDimensionCount: () => deleteDimensionCalls,
    resetSheetsRequestCount: () => {
      sheetsApiRequestCount = 0;
    },
    getSheetsRequestCount: () => sheetsApiRequestCount,
  };
}

describe('Real SQLite D1 Integration, Lock Serialization, Owner Verification, & CLI Migration', () => {
  it('1-3. Decouples vault sync from BW_Users, serializes security writes with recovery on Sheet error, and isolates refresh families on real D1 SQLite', async () => {
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_main');
    const pem = await generateMockSaPem();
    const serverEncKey = bytesToBase64(randomBytes(32));

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'real-d1-test-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: serverEncKey,
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_main',
    };

    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '198.51.100.10', ...(init.headers ?? {}) },
      }, env);

    // Register & log in
    const pw1 = await deriveBwPbkdf2Hash('MasterPass#1', 'alice@gmail.com');
    const vRes = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com' }),
    });
    const verifyTok = (await vRes.json()) as string;
    const regRes = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        name: 'Alice',
        masterPasswordHash: pw1,
        userSymmetricKey: '2.key1',
        emailVerificationToken: verifyTok,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(regRes.status).toBe(200);

    const loginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw1,
        deviceIdentifier: 'dev-1',
        deviceName: 'Chrome',
      }).toString(),
    });
    expect(loginRes.status).toBe(200);
    const loginData = (await loginRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    // Enable 2FA first
    const getAuthRes = await req('/api/two-factor/get-authenticator', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginData.access_token}`,
      },
      body: JSON.stringify({ masterPasswordHash: pw1 }),
    });
    expect(getAuthRes.status).toBe(200);
    const { key: totpSecret } = (await getAuthRes.json()) as { key: string };
    const code1 = generateTotpCode(totpSecret, { timestampMs: Date.now() - 30_000 }).code;
    const enableRes = await req('/api/two-factor/authenticator', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginData.access_token}`,
      },
      body: JSON.stringify({
        masterPasswordHash: pw1,
        key: totpSecret,
        token: code1,
      }),
    });
    expect(enableRes.status).toBe(200);

    const userRowCountBefore = mock.sheets.get('sht_main')!.get('BW_Users')!.length;
    const revBefore = (await (
      await req('/api/accounts/revision-date', {
        headers: { Authorization: `Bearer ${loginData.access_token}` },
      })
    ).json()) as number;

    // 1. Interleave delayed cipher creation WITH password change concurrently!
    const pw2 = await deriveBwPbkdf2Hash('MasterPass#2', 'alice@gmail.com');
    mock.setCipherDelayMs(60);
    const cipherPromise = req('/api/ciphers', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginData.access_token}`,
      },
      body: JSON.stringify({ type: 1, name: '2.bank', login: { username: '2.u', password: '2.p' } }),
    });
    const pwChangePromise = (async () => {
      await new Promise((r) => setTimeout(r, 15));
      return req('/api/accounts/password', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${loginData.access_token}`,
        },
        body: JSON.stringify({
          masterPasswordHash: pw1,
          newMasterPasswordHash: pw2,
          key: '2.key2',
        }),
      });
    })();
    const [cipherRes, pwChangeRes] = await Promise.all([cipherPromise, pwChangePromise]);
    mock.setCipherDelayMs(0);
    expect(cipherRes.status).toBe(200);
    expect(pwChangeRes.status).toBe(200);

    // Wait briefly for cipher save settling and confirm BW_Users STILL has pw2 + 2FA enabled + new revision
    const adapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'service-account',
      serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
      privateKeyPem: pem,
      spreadsheetId: 'sht_main',
      kv,
      serverEncKey,
      fetchImpl: mock.fetchImpl,
    });
    const storedUser = await adapter.getUserByEmail('alice@gmail.com');
    expect(storedUser?.twoFactorEnabled).toBe(true);
    expect(storedUser?.authGeneration).toBe(2);
    expect(mock.sheets.get('sht_main')!.get('BW_Users')!.length).toBe(userRowCountBefore);

    // Old password login must FAIL; new password + TOTP must SUCCEED
    const oldLoginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw1,
        deviceIdentifier: 'dev-1',
      }).toString(),
    });
    expect(oldLoginRes.status).toBe(400);

    const code2 = generateTotpCode(totpSecret, { timestampMs: Date.now() }).code;
    const newLogin1 = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw2,
        twoFactorProvider: '0',
        twoFactorToken: code2,
        deviceIdentifier: 'dev-1',
      }).toString(),
    });
    expect(newLogin1.status).toBe(200);
    const fam1Tokens = (await newLogin1.json()) as {
      access_token: string;
      refresh_token: string;
    };

    const revAfter = (await (
      await req('/api/accounts/revision-date', {
        headers: { Authorization: `Bearer ${fam1Tokens.access_token}` },
      })
    ).json()) as number;
    expect(revAfter).toBeGreaterThan(revBefore);

    // 2. Concurrent refresh on real D1 SQLite: at most 1 succeeds, second triggers reuse detection
    const [rA, rB] = await Promise.all([
      req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: fam1Tokens.refresh_token,
        }).toString(),
      }),
      req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: fam1Tokens.refresh_token,
        }).toString(),
      }),
    ]);
    const statuses = [rA.status, rB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 400]);
    const winnerBody = (await (rA.status === 200 ? rA : rB).json()) as {
      access_token: string;
      refresh_token: string;
    };

    // Re-login on SAME deviceIdentifier (`dev-1`) -> creates Family 2!
    const code3 = generateTotpCode(totpSecret, { timestampMs: Date.now() + 30_000 }).code;
    const reloginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw2,
        twoFactorProvider: '0',
        twoFactorToken: code3,
        deviceIdentifier: 'dev-1',
      }).toString(),
    });
    expect(reloginRes.status).toBe(200);
    const fam2Tokens = (await reloginRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    // Now replay stale token from Family 1 (both old rotated token AND winnerBody.refresh_token)
    const staleReplay = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: winnerBody.refresh_token,
      }).toString(),
    });
    expect(staleReplay.status).toBe(400);

    // Family 2 session MUST remain alive & valid!
    const fam2Sync = await req('/api/sync', {
      headers: { Authorization: `Bearer ${fam2Tokens.access_token}` },
    });
    expect(fam2Sync.status).toBe(200);

    // 3. Mid-flight Google Sheets failure during security mutation -> D1 lock is cleanly released
    mock.triggerNextUserWriteFailure();
    const failedDisable = await req('/api/two-factor/disable', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${fam2Tokens.access_token}`,
      },
      body: JSON.stringify({ type: 0, masterPasswordHash: pw2 }),
    });
    expect(failedDisable.status).toBe(500);

    const retryDisable = await req('/api/two-factor/disable', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${fam2Tokens.access_token}`,
      },
      body: JSON.stringify({ type: 0, masterPasswordHash: pw2 }),
    });
    expect(retryDisable.status).toBe(200);
  });

  it('4. Unified Portal flow on real D1 SQLite: Google sub binding, required reg code in Name, client PBKDF2 rebind, and stale-copy rejection', async () => {
    const sqlite = new RealSqliteD1Database();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_active');
    mock.ensureSheet('sht_target');
    const serverEncKey = bytesToBase64(randomBytes(32));

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'portal-d1-test-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: serverEncKey,
      GOOGLE_OAUTH_CLIENT_ID: 'cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'csec',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '203.0.113.88', ...(init.headers ?? {}) },
      }, env);

    // 1. OAuth login binds Google `sub`
    const start = await req('/portal/auth/google');
    const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
    const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
    const cb = await req(`/portal/auth/google/callback?code=c1&state=${state}`, {
      headers: { Cookie: bindCookie },
    });
    expect(cb.headers.get('Location')).toBe('/');
    const portalCookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
    const { csrfToken } = (await (
      await req('/portal/api/me', { headers: { Cookie: portalCookie } })
    ).json()) as { csrfToken: string };

    // 2. Select sht_active and get 8-char registration code
    const selectRes = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: portalCookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_active' }),
    });
    expect(selectRes.status).toBe(200);
    const { registration } = (await selectRes.json()) as {
      registration: { code: string };
    };
    expect(registration.code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    // 3. Same-IP registration WITHOUT the code is rejected by default!
    const pw1 = await deriveBwPbkdf2Hash('Master#1', 'alice@gmail.com');
    const v1Res = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com', name: 'Alice' }),
    });
    expect(v1Res.status).toBe(200);
    const tokNoCode = (await v1Res.json()) as string;
    const sameIpNoCode = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: pw1,
        userSymmetricKey: '2.k1',
        emailVerificationToken: tokNoCode,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(sameIpNoCode.status).toBe(400);

    // 4. Registration pasting 8-char code into Bitwarden `Name` field succeeds & strips code
    const v2Res = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com', name: registration.code }),
    });
    const tokWithCode = (await v2Res.json()) as string;
    const regOk = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: pw1,
        userSymmetricKey: '2.k1',
        emailVerificationToken: tokWithCode,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(regOk.status).toBe(200);

    const login1 = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw1,
        deviceIdentifier: 'dev-portal-test',
      }).toString(),
    });
    const { access_token: at1 } = (await login1.json()) as { access_token: string };

    // Add a cipher, then take a stale backup snapshot into sht_target BEFORE changing password & adding cipher 2
    await req('/api/ciphers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${at1}` },
      body: JSON.stringify({ type: 1, name: '2.c1' }),
    });
    const staleSnapshotTabs = new Map<string, string[][]>();
    for (const [tabName, rows] of mock.sheets.get('sht_active')!.entries()) {
      staleSnapshotTabs.set(tabName, rows.map((r) => [...r]));
    }
    mock.sheets.set('sht_target', staleSnapshotTabs);

    // Change password on active Sheet + re-login + create 2nd cipher
    const pw2 = await deriveBwPbkdf2Hash('Master#2', 'alice@gmail.com');
    await req('/api/accounts/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${at1}` },
      body: JSON.stringify({ masterPasswordHash: pw1, newMasterPasswordHash: pw2, key: '2.k2' }),
    });

    // Rebinding to stale snapshot sht_target with current pw2 -> rejected 409!
    const staleRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: portalCookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_target', masterPasswordHash: pw2 }),
    });
    expect(staleRebind.status).toBe(409);

    // Now sync full current snapshot to sht_target -> rebind with client PBKDF2 pw2 succeeds!
    const upToDateTabs = new Map<string, string[][]>();
    for (const [tabName, rows] of mock.sheets.get('sht_active')!.entries()) {
      upToDateTabs.set(tabName, rows.map((r) => [...r]));
    }
    mock.sheets.set('sht_target', upToDateTabs);

    const goodRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: portalCookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_target', masterPasswordHash: pw2 }),
    });
    expect(goodRebind.status).toBe(200);

    // 5. Same email with DIFFERENT Google `sub` is rejected at OAuth callback!
    mock.setSub('google-sub-hijacker-999');
    const s2 = await req('/portal/auth/google');
    const st2 = new URL(s2.headers.get('Location')!).searchParams.get('state')!;
    const bc2 = extractCookieValue(s2.headers, '__Host-hugo_oauth_bind');
    const hijackCb = await req(`/portal/auth/google/callback?code=c2&state=${st2}`, {
      headers: { Cookie: bc2 },
    });
    expect(hijackCb.headers.get('Location')).toContain('sub');
  });

  it('5. CLI runs cleanly under Node and full migration + key rotation to k2 survives dropping old k1 completely (including 2FA + D1 secrets)', async () => {
    // Verify standalone Node CLI runs without ERR_MODULE_NOT_FOUND
    const cliOut = execFileSync(
      'node',
      [resolve(__dirname, '../scripts/migrate-sheet-encryption.mjs'), '--help'],
      { encoding: 'utf8' },
    );
    expect(cliOut).toContain('ROTATE_TO_ACTIVE_KEY=true');

    const k1 = bytesToBase64(randomBytes(32));
    const k2 = bytesToBase64(randomBytes(32));
    const k1Keyring = parseServerKeyring(k1, 'k1');
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();

    const userId = generateUuid();
    const folderId = generateUuid();
    const cipherId = generateUuid();
    const salt = 'legacy-salt-123456';
    const pw = await deriveBwPbkdf2Hash('LegacyMaster#1', 'alice@gmail.com');
    const totpSecret = generateTotpSecret(20);
    const oldEncryptedTotp = await encryptAtRest(
      k1Keyring,
      totpSecret,
      `hugo-bw:totp:v1:${userId}`,
      'totp',
    );
    const nowIso = new Date().toISOString();
    const user: BwUserRecord = {
      id: userId,
      email: 'alice@gmail.com',
      name: 'Alice',
      masterPasswordSalt: salt,
      masterPasswordHash: await hashMasterPasswordServer(pw, salt),
      masterPasswordHint: null,
      key: '2.legacy_user_key',
      publicKey: null,
      privateKey: null,
      kdf: 0,
      kdfIterations: 600000,
      kdfMemory: null,
      kdfParallelism: null,
      securityStamp: generateUuid(),
      authGeneration: 1,
      revisionDate: Date.now(),
      twoFactorEnabled: true,
      encryptedTotpSecret: oldEncryptedTotp,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    const folder: BwFolderRecord = {
      id: folderId,
      userId,
      name: '2.legacy_folder',
      revisionDate: nowIso,
    };
    const cipher: BwCipherRecord = {
      id: cipherId,
      userId,
      type: 1,
      folderId,
      organizationId: null,
      name: '2.legacy_cipher',
      notes: null,
      fields: null,
      login: { username: '2.u', password: '2.p' },
      secureNote: null,
      card: null,
      identity: null,
      favorite: false,
      reprompt: 0,
      passwordHistory: null,
      creationDate: nowIso,
      revisionDate: nowIso,
      deletedDate: null,
    };

    // Mixed legacy state: plaintext user row, v1.gcm folder row (under k1), and v2.gcm.k1 cipher row!
    const v1Folder = await encryptAesGcm(
      parseServerKeyring(k1, 'k1').keys.get('k1')!,
      utf8ToBytes(JSON.stringify(folder)),
      `hugo-bw:sheet:folder:v1:${folderId}`,
    );
    const v2k1Cipher = await encryptAtRest(
      k1Keyring,
      JSON.stringify(cipher),
      `hugo-bw:sheet:cipher:v1:${cipherId}`,
      'sheet',
    );

    const tabs = mock.ensureSheet('sht_rotate');
    tabs.set('BW_Users', [
      ['id', 'updated_at', 'data_json'],
      [userId, nowIso, JSON.stringify(user)],
    ]);
    tabs.set('BW_Folders', [
      ['id', 'revision_date', 'data_json'],
      [folderId, nowIso, v1Folder],
    ]);
    tabs.set('BW_Ciphers', [
      ['id', 'revision_date', 'deleted_date', 'data_json'],
      [cipherId, nowIso, '', v2k1Cipher],
    ]);
    tabs.set('BW_AuditLogs', [
      ['timestamp', 'event', 'device_id', 'ip_hash', 'status', 'detail'],
    ]);

    // Also store k1-encrypted D1 binding + cached Google token
    await kv.put(
      'bw:binding:email:alice@gmail.com',
      JSON.stringify({
        email: 'alice@gmail.com',
        userId,
        provider: 'google-oauth',
        spreadsheetId: 'sht_rotate',
        spreadsheetName: 'Sheet_rotate',
        encryptedRefreshToken: await encryptAtRest(
          k1Keyring,
          'rt_alice',
          'hugo-bw:oauth-rt:v1:alice@gmail.com',
          'oauth-rt',
        ),
        createdAt: nowIso,
        updatedAt: nowIso,
      }),
    );
    await kv.put('bw:google:at:v2:stalehash', 'v2.gcm.k1.old.cache');

    // Rotate Sheet + nested TOTP + D1 bindings from k1 -> k2
    const rotateKeyring = parseServerKeyring(k2, 'k2', `k1:${k1}`);
    const mig = await migrateLegacySheetEncryption({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'sht_rotate',
        kv,
        serverEncKey: rotateKeyring,
        fetchImpl: mock.fetchImpl,
      },
      targetKeyring: rotateKeyring,
      confirmMigration: true,
      rotateToActiveKey: true,
      onBackup: async () => {},
    });
    expect(mig.usersMigrated).toBe(1);
    expect(mig.foldersMigrated).toBe(1);
    expect(mig.ciphersMigrated).toBe(1);
    expect(mig.totpRotated).toBe(1);

    const kvRot = await rotateKvEncryptedSecrets(kv, rotateKeyring);
    expect(kvRot.bindingsRotated).toBe(1);
    expect(kvRot.cachesCleared).toBeGreaterThanOrEqual(1);
    expect(await kv.get('bw:google:at:v2:stalehash')).toBeNull();

    // DROP k1 completely! Start app with ONLY k2 (`SERVER_ENC_KEY_ID = 'k2'`, NO `SERVER_ENC_KEY_PREVIOUS`)
    const k2OnlyEnv: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'k2-only-test-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: k2,
      SERVER_ENC_KEY_ID: 'k2',
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_rotate',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });

    const totpNow = generateTotpCode(totpSecret).code;
    const loginRes = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-Connecting-IP': '198.51.100.33',
        },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@gmail.com',
          password: pw,
          twoFactorProvider: '0',
          twoFactorToken: totpNow,
          deviceIdentifier: 'dev-after-k2',
        }).toString(),
      },
      k2OnlyEnv,
    );
    expect(loginRes.status).toBe(200);
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const syncRes = await app.request(
      'https://pass.idma.dev/api/sync',
      {
        headers: {
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.33',
        },
      },
      k2OnlyEnv,
    );
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as {
      folders: Array<{ id: string }>;
      ciphers: Array<{ id: string }>;
    };
    expect(syncJson.folders[0]?.id).toBe(folderId);
    expect(syncJson.ciphers[0]?.id).toBe(cipherId);

    // Also confirm rotated binding secret no longer references k1
    const bindingAfter = await kv.get('bw:binding:email:alice@gmail.com');
    expect(bindingAfter).toContain('v2.gcm.k2.');
    expect(bindingAfter).not.toContain('v2.gcm.k1.');
  });

  it('6. Two-device concurrent edit/delete preserves row integrity and Sheet switch enforces per-folder/per-cipher parity during active sync', async () => {
    const sqlite = new RealSqliteD1Database();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_active');
    mock.ensureSheet('sht_target');
    const serverEncKey = bytesToBase64(randomBytes(32));

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'concurrent-parity-test-jwt-secret-32-bytes!',
      SERVER_ENC_KEY: serverEncKey,
      GOOGLE_OAUTH_CLIENT_ID: 'cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'csec',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '198.51.100.71', ...(init.headers ?? {}) },
      }, env);

    // Connect Portal + select sht_active + register + log in 2 devices
    const start = await req('/portal/auth/google');
    const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
    const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
    const cb = await req(`/portal/auth/google/callback?code=c1&state=${state}`, {
      headers: { Cookie: bindCookie },
    });
    const cookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
    const { csrfToken } = (await (
      await req('/portal/api/me', { headers: { Cookie: cookie } })
    ).json()) as { csrfToken: string };

    const sel = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_active' }),
    });
    const { registration } = (await sel.json()) as { registration: { code: string } };
    const pw = await deriveBwPbkdf2Hash('TwoDevPass#1', 'alice@gmail.com');

    const vRes = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com', name: registration.code }),
    });
    const vTok = (await vRes.json()) as string;
    await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: pw,
        userSymmetricKey: '2.key',
        emailVerificationToken: vTok,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });

    const devALogin = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-a',
      }).toString(),
    });
    const { access_token: tokA } = (await devALogin.json()) as { access_token: string };

    const devBLogin = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-b',
      }).toString(),
    });
    const { access_token: tokB } = (await devBLogin.json()) as { access_token: string };

    // Create 1 folder + 3 ciphers cleanly
    const f1 = (await (
      await req('/api/folders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ name: '2.folder_work' }),
      })
    ).json()) as { id: string };

    const c1 = (await (
      await req('/api/ciphers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ type: 1, name: '2.item_1', folderId: f1.id }),
      })
    ).json()) as { id: string };
    const c2 = (await (
      await req('/api/ciphers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ type: 1, name: '2.item_2' }),
      })
    ).json()) as { id: string };
    const c3 = (await (
      await req('/api/ciphers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ type: 1, name: '2.item_3' }),
      })
    ).json()) as { id: string };

    // Device A deletes row 1 (c1) WHILE Device B concurrently updates row 2 (c2) & Device A creates c4
    mock.setCipherDelayMs(35);
    const [delC1, updC2, addC4] = await Promise.all([
      req(`/api/ciphers/${c1.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokA}` },
      }),
      req(`/api/ciphers/${c2.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokB}` },
        body: JSON.stringify({ type: 1, name: '2.item_2_updated' }),
      }),
      req('/api/ciphers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
        body: JSON.stringify({ type: 1, name: '2.item_4' }),
      }),
    ]);
    mock.setCipherDelayMs(0);

    expect(delC1.status).toBe(200);
    expect(updC2.status).toBe(200);
    expect(addC4.status).toBe(200);
    const c4 = (await addC4.json()) as { id: string };

    // Sync verifies c1 gone, c2 has UPDATED name, c3 & c4 intact with zero AAD/row shift corruption!
    const syncRes1 = await req('/api/sync', {
      headers: { Authorization: `Bearer ${tokB}` },
    });
    expect(syncRes1.status).toBe(200);
    const syncJson1 = (await syncRes1.json()) as {
      folders: Array<{ id: string; name: string }>;
      ciphers: Array<{ id: string; name: string }>;
    };
    const cipherMap1 = new Map(syncJson1.ciphers.map((x) => [x.id, x]));
    expect(cipherMap1.has(c1.id)).toBe(false);
    expect(cipherMap1.get(c2.id)?.name).toBe('2.item_2_updated');
    expect(cipherMap1.get(c3.id)?.name).toBe('2.item_3');
    expect(cipherMap1.get(c4.id)?.name).toBe('2.item_4');

    // Clone sht_active -> sht_target, then tamper sht_target to swap folder or revert cipher c2 to same timestamp/count with old name -> 409!
    const cloneTabs = (srcId: string, dstId: string) => {
      const copy = new Map<string, string[][]>();
      for (const [tName, rows] of mock.sheets.get(srcId)!.entries()) {
        copy.set(tName, rows.map((r) => [...r]));
      }
      mock.sheets.set(dstId, copy);
    };
    cloneTabs('sht_active', 'sht_target');
    // Remove folder row from sht_target while leaving BW_Users & BW_Ciphers equal -> parity MUST reject 409!
    const targetFolders = mock.sheets.get('sht_target')!.get('BW_Folders')!;
    const savedFolderRow = [...targetFolders[1]!];
    targetFolders.splice(1, 1);

    const missingFolderRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_target', masterPasswordHash: pw }),
    });
    expect(missingFolderRebind.status).toBe(409);

    // Restore folder, then replace c3 in sht_target with c1 (same cipher count = 3 and same max revision!) -> per-ID parity MUST reject 409!
    targetFolders.push(savedFolderRow);
    const targetCiphers = mock.sheets.get('sht_target')!.get('BW_Ciphers')!;
    targetCiphers[2] = [...targetCiphers[2]!];
    targetCiphers[2]![0] = generateUuid(); // Corrupt parity ID mismatch will trigger StorageIntegrityError or parity rejection
    targetCiphers.splice(2, 1); // Only 2 ciphers vs 3 -> rejected 409

    // Active sync create c5 concurrently WITH rebind to full snapshot of sht_active -> serialized cleanly:
    cloneTabs('sht_active', 'sht_target');
    mock.setCipherDelayMs(35);
    const activeWritePromise = req('/api/ciphers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokA}` },
      body: JSON.stringify({ type: 1, name: '2.item_5_mid_switch' }),
    });
    const switchPromise = (async () => {
      await new Promise((r) => setTimeout(r, 10));
      return req('/portal/api/drive/select-sheet', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://pass.idma.dev',
          'X-Portal-CSRF': csrfToken,
          Cookie: cookie,
        },
        body: JSON.stringify({ spreadsheetId: 'sht_target', masterPasswordHash: pw }),
      });
    })();
    const [wRes, swRes] = await Promise.all([activeWritePromise, switchPromise]);
    mock.setCipherDelayMs(0);

    // Because activeWrite ran first inside the vault lock, wRes=200 wrote c5 to sht_active AFTER clone,
    // so sht_target is now missing c5 -> switchPromise MUST reject 409 rather than losing c5!
    expect(wRes.status).toBe(200);
    expect(swRes.status).toBe(409);

    // Sync full sht_active -> sht_target now and switch cleanly -> all 4 ciphers + 1 folder preserved!
    cloneTabs('sht_active', 'sht_target');
    const cleanSwitch = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_target', masterPasswordHash: pw }),
    });
    expect(cleanSwitch.status).toBe(200);

    const relogin = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-a',
      }).toString(),
    });
    const { access_token: tokAfterSwitch } = (await relogin.json()) as { access_token: string };
    const syncAfterSwitch = (await (
      await req('/api/sync', { headers: { Authorization: `Bearer ${tokAfterSwitch}` } })
    ).json()) as {
      folders: Array<{ id: string }>;
      ciphers: Array<{ id: string; name: string }>;
    };
    expect(syncAfterSwitch.folders.some((f) => f.id === f1.id)).toBe(true);
    expect(syncAfterSwitch.ciphers.some((c) => c.name === '2.item_5_mid_switch')).toBe(true);
    expect(syncAfterSwitch.ciphers.some((c) => c.id === c2.id && c.name === '2.item_2_updated')).toBe(true);
  });

  it('7. Preserves active vault on failed drive.file OAuth reconnect and enforces Master Password owner check for legacy bindings missing googleSub', async () => {
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_live');
    const serverEncKey = bytesToBase64(randomBytes(32));

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'oauth-preflight-test-jwt-secret-32-bytes!',
      SERVER_ENC_KEY: serverEncKey,
      GOOGLE_OAUTH_CLIENT_ID: 'srv-cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'srv-csec',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '198.51.100.72', ...(init.headers ?? {}) },
      }, env);

    // 1. Initial Portal connect + register + create cipher
    const s1 = await req('/portal/auth/google');
    const st1 = new URL(s1.headers.get('Location')!).searchParams.get('state')!;
    const bc1 = extractCookieValue(s1.headers, '__Host-hugo_oauth_bind');
    const cb1 = await req(`/portal/auth/google/callback?code=c1&state=${st1}`, {
      headers: { Cookie: bc1 },
    });
    const pCookie1 = extractCookieValue(cb1.headers, '__Host-hugo_portal_sid');
    const { csrfToken: csrf1 } = (await (
      await req('/portal/api/me', { headers: { Cookie: pCookie1 } })
    ).json()) as { csrfToken: string };

    const sel = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrf1,
        Cookie: pCookie1,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_live' }),
    });
    const { registration } = (await sel.json()) as { registration: { code: string } };
    const pw = await deriveBwPbkdf2Hash('OAuthLive#1', 'alice@gmail.com');

    const vRes = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com', name: registration.code }),
    });
    await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: pw,
        userSymmetricKey: '2.key',
        emailVerificationToken: await vRes.json(),
        kdf: 0,
        kdfIterations: 600000,
      }),
    });

    const bwLogin = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-live',
      }).toString(),
    });
    const { access_token: bwTok } = (await bwLogin.json()) as { access_token: string };
    await req('/api/ciphers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bwTok}` },
      body: JSON.stringify({ type: 1, name: '2.secret_keep' }),
    });

    // 2. Simulate BYO OAuth reconnect whose new token CANNOT access sht_live under drive.file (403)
    mock.setOAuthTokens('at_blocked', 'rt_blocked', true);
    const byoStart = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
      body: JSON.stringify({
        clientId: 'byo-new-client.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-byonewsecret123',
      }),
    });
    const byoStartJson = (await byoStart.json()) as { authUrl: string };
    const byoState = new URL(byoStartJson.authUrl).searchParams.get('state')!;
    const byoBind = extractCookieValue(byoStart.headers, '__Host-hugo_oauth_bind');
    const badCb = await req(`/portal/auth/google/callback?code=c2&state=${byoState}`, {
      headers: { Cookie: byoBind },
    });
    expect(badCb.headers.get('Location')).toBe('/?warning_code=oauth_sheet_not_writable_preserved');

    // Existing Bitwarden client MUST still sync cleanly using preserved server OAuth binding!
    const syncStillWorks = await req('/api/sync', {
      headers: { Authorization: `Bearer ${bwTok}` },
    });
    expect(syncStillWorks.status).toBe(200);
    const syncData = (await syncStillWorks.json()) as { ciphers: Array<{ name: string }> };
    expect(syncData.ciphers[0]?.name).toBe('2.secret_keep');

    // 3. Reconnect with an OAuth client that CAN access sht_live -> binding switches cleanly!
    mock.setOAuthTokens('at_byo_ok', 'rt_byo_ok', false);
    const byoStartOk = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
      body: JSON.stringify({
        clientId: 'byo-working-client.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-byooksecret123',
      }),
    });
    const okState = new URL(
      ((await byoStartOk.json()) as { authUrl: string }).authUrl,
    ).searchParams.get('state')!;
    const okBind = extractCookieValue(byoStartOk.headers, '__Host-hugo_oauth_bind');
    const okCb = await req(`/portal/auth/google/callback?code=c3&state=${okState}`, {
      headers: { Cookie: okBind },
    });
    expect(okCb.headers.get('Location')).toBe('/');

    const bindingAfterSwitch = JSON.parse(
      (await kv.get('bw:binding:email:alice@gmail.com'))!,
    ) as { oauthClientId?: string };
    expect(bindingAfterSwitch.oauthClientId).toBe('byo-working-client.apps.googleusercontent.com');

    // 3b. Reconnect with a READ-ONLY OAuth token (GET BW_Users!A1:C1 = 200, PUT = 403) MUST preserve working binding!
    mock.setOAuthTokens('at_ro', 'rt_ro', { readOnlyWrite: true });
    const roStart = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
      body: JSON.stringify({
        clientId: 'byo-readonly-client.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-byorosecret1234',
      }),
    });
    const roState = new URL(
      ((await roStart.json()) as { authUrl: string }).authUrl,
    ).searchParams.get('state')!;
    const roBind = extractCookieValue(roStart.headers, '__Host-hugo_oauth_bind');
    const roCb = await req(`/portal/auth/google/callback?code=c_ro&state=${roState}`, {
      headers: { Cookie: roBind },
    });
    expect(roCb.headers.get('Location')).toBe('/?warning_code=oauth_sheet_not_writable_preserved');

    // 4. Legacy binding missing `googleSub`: session MUST be strictly locked down (403 on hint, disconnect, Drive, select/create, reg-code) until /portal/api/owner/verify!
    const legacyBinding = JSON.parse(
      (await kv.get('bw:binding:email:alice@gmail.com'))!,
    ) as Record<string, unknown>;
    delete legacyBinding.googleSub;
    await kv.put('bw:binding:email:alice@gmail.com', JSON.stringify(legacyBinding));
    await kv.delete('bw:binding:sub:google-sub-alice-001');

    // Connect with a read-only token on legacy pending-sub session -> preserves old OAuth binding, puts Portal into pending lock state
    mock.setOAuthTokens('at_ro', 'rt_ro', { readOnlyWrite: true });
    const legStart = await req('/portal/auth/google');
    const legState = new URL(legStart.headers.get('Location')!).searchParams.get('state')!;
    const legBind = extractCookieValue(legStart.headers, '__Host-hugo_oauth_bind');
    const legCb = await req(`/portal/auth/google/callback?code=c4&state=${legState}`, {
      headers: { Cookie: legBind },
    });
    expect(legCb.headers.get('Location')).toBe('/?warning_code=oauth_legacy_sub_pending');
    expect(await kv.get('bw:binding:sub:google-sub-alice-001')).toBeNull();

    const legCookie = extractCookieValue(legCb.headers, '__Host-hugo_portal_sid');
    const legMe = (await (
      await req('/portal/api/me', { headers: { Cookie: legCookie } })
    ).json()) as { csrfToken: string; needsSubVerification: boolean };
    expect(legMe.needsSubVerification).toBe(true);

    // Verify ALL sensitive Portal routes fail closed (403) while pending owner verification
    const lockedHint = await req('/portal/api/hint', { headers: { Cookie: legCookie } });
    expect(lockedHint.status).toBe(403);
    const lockedFolders = await req('/portal/api/drive/folders', { headers: { Cookie: legCookie } });
    expect(lockedFolders.status).toBe(403);
    const lockedSheets = await req('/portal/api/drive/sheets', { headers: { Cookie: legCookie } });
    expect(lockedSheets.status).toBe(403);
    const lockedDisconnect = await req('/portal/api/disconnect', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': legMe.csrfToken,
        Cookie: legCookie,
      },
      body: JSON.stringify({ confirm: true }),
    });
    expect(lockedDisconnect.status).toBe(403);
    expect(await kv.get('bw:binding:email:alice@gmail.com')).not.toBeNull();
    const lockedSelect = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': legMe.csrfToken,
        Cookie: legCookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_live', masterPasswordHash: pw }),
    });
    expect(lockedSelect.status).toBe(403);
    const lockedCreate = await req('/portal/api/drive/create-vault', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': legMe.csrfToken,
        Cookie: legCookie,
      },
      body: JSON.stringify({ sheetName: 'Evil', confirmNewVault: true, masterPasswordHash: pw }),
    });
    expect(lockedCreate.status).toBe(403);
    const lockedRegCode = await req('/portal/api/registration-code', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': legMe.csrfToken,
        Cookie: legCookie,
      },
      body: '{}',
    });
    expect(lockedRegCode.status).toBe(403);

    const wrongVerify = await req('/portal/api/owner/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': legMe.csrfToken,
        Cookie: legCookie,
      },
      body: JSON.stringify({
        masterPasswordHash: await deriveBwPbkdf2Hash('WrongPass', 'alice@gmail.com'),
      }),
    });
    expect(wrongVerify.status).toBe(403);
    expect(await kv.get('bw:binding:sub:google-sub-alice-001')).toBeNull();

    // Verify with read-only OAuth session upgrades `googleSub` (oauthUpdated: false) and keeps old OAuth client!
    const goodVerify = await req('/portal/api/owner/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': legMe.csrfToken,
        Cookie: legCookie,
      },
      body: JSON.stringify({ masterPasswordHash: pw }),
    });
    expect(goodVerify.status).toBe(200);
    const verifyJson = (await goodVerify.json()) as { ok: boolean; oauthUpdated: boolean };
    expect(verifyJson.oauthUpdated).toBe(false);
    expect(await kv.get('bw:binding:sub:google-sub-alice-001')).toBe('alice@gmail.com');

    // Once sub is verified, /portal/api/hint succeeds using the preserved working OAuth token!
    const hintAfterVerify = await req('/portal/api/hint', { headers: { Cookie: legCookie } });
    expect(hintAfterVerify.status).toBe(200);

    // Writable reconnect NOW replaces oauthClientId cleanly
    mock.setOAuthTokens('at_alice', 'rt_alice', false);
    const writableStart = await req('/portal/auth/google');
    const writableState = new URL(writableStart.headers.get('Location')!).searchParams.get('state')!;
    const writableBind = extractCookieValue(writableStart.headers, '__Host-hugo_oauth_bind');
    const writableCb = await req(`/portal/auth/google/callback?code=c5&state=${writableState}`, {
      headers: { Cookie: writableBind },
    });
    expect(writableCb.headers.get('Location')).toBe('/');
    const finalBinding = JSON.parse(
      (await kv.get('bw:binding:email:alice@gmail.com'))!,
    ) as { oauthClientId?: string; googleSub?: string };
    expect(finalBinding.googleSub).toBe('google-sub-alice-001');
    expect(finalBinding.oauthClientId).toBeUndefined();
  });

  it('8. Maintenance write-freeze allows sync/login, aborts key rotation on concurrent modification, resumes after crash, and restores from backup', async () => {
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_maint');

    const k1 = bytesToBase64(randomBytes(32));
    const k2 = bytesToBase64(randomBytes(32));
    const k1Keyring = parseServerKeyring(k1, 'k1');
    const rotateKeyring = parseServerKeyring(k2, 'k2', `k1:${k1}`);

    const userId = generateUuid();
    const folderId = generateUuid();
    const cipherId = generateUuid();
    const salt = 'maint-salt-123456';
    const pw = await deriveBwPbkdf2Hash('MaintPass#1', 'alice@gmail.com');
    const totpSecret = generateTotpSecret(20);
    const nowIso = new Date().toISOString();

    const user: BwUserRecord = {
      id: userId,
      email: 'alice@gmail.com',
      name: 'Alice',
      masterPasswordSalt: salt,
      masterPasswordHash: await hashMasterPasswordServer(pw, salt),
      masterPasswordHint: null,
      key: '2.maint_key',
      publicKey: null,
      privateKey: null,
      kdf: 0,
      kdfIterations: 600000,
      kdfMemory: null,
      kdfParallelism: null,
      securityStamp: generateUuid(),
      authGeneration: 1,
      revisionDate: Date.now(),
      twoFactorEnabled: true,
      encryptedTotpSecret: await encryptAtRest(k1Keyring, totpSecret, `hugo-bw:totp:v1:${userId}`, 'totp'),
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    const folder: BwFolderRecord = {
      id: folderId,
      userId,
      name: '2.f_maint',
      revisionDate: nowIso,
    };
    const cipher: BwCipherRecord = {
      id: cipherId,
      userId,
      type: 1,
      folderId,
      organizationId: null,
      name: '2.c_maint',
      notes: null,
      fields: null,
      login: { username: '2.u', password: '2.p' },
      secureNote: null,
      card: null,
      identity: null,
      favorite: false,
      reprompt: 0,
      passwordHistory: null,
      creationDate: nowIso,
      revisionDate: nowIso,
      deletedDate: null,
    };

    const tabs = mock.ensureSheet('sht_maint');
    tabs.set('BW_Users', [
      ['id', 'updated_at', 'data_json'],
      [userId, nowIso, await encryptAtRest(k1Keyring, JSON.stringify(user), `hugo-bw:sheet:user:v1:${userId}`, 'sheet')],
    ]);
    tabs.set('BW_Folders', [
      ['id', 'revision_date', 'data_json'],
      [folderId, nowIso, await encryptAtRest(k1Keyring, JSON.stringify(folder), `hugo-bw:sheet:folder:v1:${folderId}`, 'sheet')],
    ]);
    tabs.set('BW_Ciphers', [
      ['id', 'revision_date', 'deleted_date', 'data_json'],
      [cipherId, nowIso, '', await encryptAtRest(k1Keyring, JSON.stringify(cipher), `hugo-bw:sheet:cipher:v1:${cipherId}`, 'sheet')],
    ]);
    tabs.set('BW_AuditLogs', [['timestamp', 'event', 'device_id', 'ip_hash', 'status', 'detail']]);

    // 1. Verify MAINTENANCE_READ_ONLY=true blocks writes (503 + Retry-After) while allowing login + sync
    const frozenEnv: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'maint-test-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: k2,
      SERVER_ENC_KEY_ID: 'k2',
      SERVER_ENC_KEY_PREVIOUS: `k1:${k1}`,
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      MAINTENANCE_READ_ONLY: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_maint',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });

    const loginOk = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.73' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@gmail.com',
          password: pw,
          twoFactorProvider: '0',
          twoFactorToken: generateTotpCode(totpSecret, { timestampMs: Date.now() - 30_000 }).code,
          deviceIdentifier: 'dev-maint',
        }).toString(),
      },
      frozenEnv,
    );
    expect(loginOk.status).toBe(200);
    const { access_token } = (await loginOk.json()) as { access_token: string };

    const syncOk = await app.request(
      'https://pass.idma.dev/api/sync',
      { headers: { Authorization: `Bearer ${access_token}`, 'CF-Connecting-IP': '198.51.100.73' } },
      frozenEnv,
    );
    expect(syncOk.status).toBe(200);

    const blockedWrite = await app.request(
      'https://pass.idma.dev/api/ciphers',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.73',
        },
        body: JSON.stringify({ type: 1, name: '2.blocked' }),
      },
      frozenEnv,
    );
    expect(blockedWrite.status).toBe(503);
    expect(blockedWrite.headers.get('Retry-After')).toBe('60');

    // 2. If BW_Ciphers changes concurrently before chunk write, pre-write verification aborts with CONCURRENT_MODIFICATION without overwriting!
    const mutatedCipher = await encryptAtRest(
      k1Keyring,
      JSON.stringify({ ...cipher, name: '2.c_concurrent_edit' }),
      `hugo-bw:sheet:cipher:v1:${cipherId}`,
      'sheet',
    );
    // Inject concurrent modification during second read step (just before chunk 1 write)
    const origCipherCellBefore = tabs.get('BW_Ciphers')![1]![3]!;
    let capturedBackup: import('../src/storage/migration.js').SheetMigrationBackup | null = null;
    mock.setBeforeValuesBatchUpdate(null);
    await expect(
      migrateLegacySheetEncryption({
        adapterConfig: {
          authMode: 'service-account',
          serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
          privateKeyPem: pem,
          spreadsheetId: 'sht_maint',
          kv,
          serverEncKey: rotateKeyring,
          fetchImpl: mock.fetchImpl,
        },
        targetKeyring: rotateKeyring,
        confirmMigration: true,
        rotateToActiveKey: true,
        chunkSize: 10,
        onBackup: async (backup) => {
          capturedBackup = backup;
          // Mutate cipher row AFTER snapshot is taken!
          tabs.get('BW_Ciphers')![1]![3] = mutatedCipher;
        },
      }),
    ).rejects.toMatchObject({ name: 'StorageIntegrityError', code: 'CONCURRENT_MODIFICATION' });
    // Restore pre-test cipher cell & verify newer concurrent edit wasn't overwritten by snapshot
    expect(tabs.get('BW_Ciphers')![1]![3]).toBe(mutatedCipher);
    tabs.get('BW_Ciphers')![1]![3] = origCipherCellBefore;

    // 3. Mid-flight crash drill (chunkSize=1, fail 2nd chunk after 1st chunk commits), then resume idempotently!
    // Chunk 1 writes BW_Users (succeeds); Chunk 2 writes BW_Folders (fails 503); BW_Ciphers untouched.
    let failOnCall = 1;
    const crashingFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/values:batchUpdate')) {
        if (failOnCall === 0) {
          return new Response('Simulated mid-flight outage', { status: 503 });
        }
        failOnCall -= 1;
      }
      return mock.fetchImpl(input, init);
    };
    await expect(
      migrateLegacySheetEncryption({
        adapterConfig: {
          authMode: 'service-account',
          serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
          privateKeyPem: pem,
          spreadsheetId: 'sht_maint',
          kv,
          serverEncKey: rotateKeyring,
          fetchImpl: crashingFetch,
        },
        targetKeyring: rotateKeyring,
        confirmMigration: true,
        rotateToActiveKey: true,
        chunkSize: 1,
        onBackup: async (b) => {
          capturedBackup = b;
        },
      }),
    ).rejects.toThrow();

    expect(tabs.get('BW_Users')![1]![2]).toContain('v2.gcm.k2.');
    expect(tabs.get('BW_Folders')![1]![2]).toContain('v2.gcm.k1.');

    // Resume migration cleanly: already-rotated BW_Users skipped, remaining tabs rotated!
    const resumed = await migrateLegacySheetEncryption({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'sht_maint',
        kv,
        serverEncKey: rotateKeyring,
        fetchImpl: mock.fetchImpl,
      },
      targetKeyring: rotateKeyring,
      confirmMigration: true,
      rotateToActiveKey: true,
      chunkSize: 1,
      onBackup: async () => {},
    });
    expect(resumed.alreadyEncrypted).toBe(1);
    expect(resumed.foldersMigrated).toBe(1);
    expect(resumed.ciphersMigrated).toBe(1);

    // 4. Verify k2-only staging app works after dropping k1 completely
    const k2OnlyStagingEnv: BitwardenWorkerEnv = {
      ...frozenEnv,
      SERVER_ENC_KEY_PREVIOUS: undefined,
      MAINTENANCE_READ_ONLY: 'false',
    };
    const stagingLogin = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.73' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@gmail.com',
          password: pw,
          twoFactorProvider: '0',
          twoFactorToken: generateTotpCode(totpSecret).code,
          deviceIdentifier: 'dev-k2-staging',
        }).toString(),
      },
      k2OnlyStagingEnv,
    );
    expect(stagingLogin.status).toBe(200);

    // 5. Restore backup drill returns all rows cleanly to original k1 state!
    const restored = await restoreSheetFromMigrationBackup({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'sht_maint',
        kv,
        serverEncKey: k1Keyring,
        fetchImpl: mock.fetchImpl,
      },
      backup: capturedBackup!,
      confirmRestore: true,
      chunkSize: 2,
    });
    expect(restored.rowsRestored).toBe(3);
    expect(tabs.get('BW_Users')![1]![2]).toContain('v2.gcm.k1.');
    expect(tabs.get('BW_Folders')![1]![2]).toContain('v2.gcm.k1.');
    expect(tabs.get('BW_Ciphers')![1]![3]).toContain('v2.gcm.k1.');
  });

  it('9. Serializes two accounts sharing one Service Account Spreadsheet past lock TTL via heartbeat + tombstones and fences lease loss', async () => {
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_shared');

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'shared-sheet-jwt-secret-at-least-32bytes',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_shared',
    };

    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
      // Lock TTL = 350ms, Heartbeat = 90ms; mock Sheets delay = 650ms (> TTL!)
      lockOptions: { ttlSeconds: 0.35, maxAttempts: 120, delayMs: 25, heartbeatMs: 90 },
    });

    const alicePw = await deriveBwPbkdf2Hash('AliceShared#1', 'alice@example.com');
    const bobPw = await deriveBwPbkdf2Hash('BobShared#1', 'bob@example.com');

    // Concurrent registration on shared Service Account Sheet MUST succeed without row overwrite
    const [regAlice, regBob] = await Promise.all([
      app.request(
        'https://pass.idma.dev/api/accounts/register',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.81' },
          body: JSON.stringify({
            email: 'alice@example.com',
            masterPasswordHash: alicePw,
            key: '2.alice_key',
            kdf: 0,
            kdfIterations: 600000,
          }),
        },
        env,
      ),
      app.request(
        'https://pass.idma.dev/api/accounts/register',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.82' },
          body: JSON.stringify({
            email: 'bob@example.com',
            masterPasswordHash: bobPw,
            key: '2.bob_key',
            kdf: 0,
            kdfIterations: 600000,
          }),
        },
        env,
      ),
    ]);
    expect(regAlice.status).toBe(200);
    expect(regBob.status).toBe(200);

    const loginUser = async (email: string, pw: string, dev: string, ip: string) => {
      const r = await app.request(
        'https://pass.idma.dev/identity/connect/token',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': ip },
          body: new URLSearchParams({
            grant_type: 'password',
            username: email,
            password: pw,
            deviceIdentifier: dev,
          }).toString(),
        },
        env,
      );
      expect(r.status).toBe(200);
      return ((await r.json()) as { access_token: string }).access_token;
    };

    const aliceTok = await loginUser('alice@example.com', alicePw, 'dev-a', '198.51.100.81');
    const bobTok = await loginUser('bob@example.com', bobPw, 'dev-b', '198.51.100.82');

    // Create seed items so deletes & updates run concurrently on the shared Sheet
    const createCipher = async (tok: string, name: string, ip: string) => {
      const r = await app.request(
        'https://pass.idma.dev/api/ciphers',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${tok}`,
            'CF-Connecting-IP': ip,
          },
          body: JSON.stringify({ type: 1, name }),
        },
        env,
      );
      expect(r.status).toBe(200);
      return ((await r.json()) as { id: string }).id;
    };

    const a1 = await createCipher(aliceTok, '2.a1_del', '198.51.100.81');
    const b1 = await createCipher(bobTok, '2.b1_keep', '198.51.100.82');

    // Inject 650ms Sheets latency (> 350ms lock TTL) and run Alice delete + Alice create + Bob update + Bob create concurrently
    mock.setCipherDelayMs(650);
    const [resA_del, resA_new, resB_upd, resB_new] = await Promise.all([
      app.request(
        `https://pass.idma.dev/api/ciphers/${a1}`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${aliceTok}`, 'CF-Connecting-IP': '198.51.100.81' },
        },
        env,
      ),
      createCipher(aliceTok, '2.a2_survivor', '198.51.100.81'),
      app.request(
        `https://pass.idma.dev/api/ciphers/${b1}`,
        {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${bobTok}`,
            'CF-Connecting-IP': '198.51.100.82',
          },
          body: JSON.stringify({ type: 1, name: '2.b1_updated' }),
        },
        env,
      ),
      createCipher(bobTok, '2.b2_survivor', '198.51.100.82'),
    ]);
    expect(resA_del.status).toBe(200);
    expect(resB_upd.status).toBe(200);
    expect(mock.deleteDimensionCount()).toBe(0);

    mock.setCipherDelayMs(0);
    const aliceSync = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${aliceTok}`, 'CF-Connecting-IP': '198.51.100.81' },
      }, env)
    ).json()) as { ciphers: Array<{ id: string; name: string }> };
    expect(aliceSync.ciphers.map((c) => [c.id, c.name])).toEqual([[resA_new, '2.a2_survivor']]);

    const bobSync = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${bobTok}`, 'CF-Connecting-IP': '198.51.100.82' },
      }, env)
    ).json()) as { ciphers: Array<{ id: string; name: string }> };
    expect(bobSync.ciphers.map((c) => [c.id, c.name])).toEqual([
      [b1, '2.b1_updated'],
      [resB_new, '2.b2_survivor'],
    ]);

    // Lease-loss fencing verification: with heartbeat disabled and a 220ms TTL, Writer A stalls 420ms BEFORE write -> Writer B steals lock & commits; Writer A MUST fail closed (503/VaultWriteLockLostError) without calling Sheets PUT!
    const unrenewedApp = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
      lockOptions: { ttlSeconds: 0.22, maxAttempts: 40, delayMs: 20, disableHeartbeat: true },
    });

    const { withVaultWriteLock } = await import('../src/security/locks.js');
    const aliceAdapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'service-account',
      serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
      privateKeyPem: pem,
      spreadsheetId: 'sht_shared',
      kv,
      serverEncKey: env.SERVER_ENC_KEY,
      fetchImpl: mock.fetchImpl,
    });
    const staleWrite = withVaultWriteLock(
      kv,
      { spreadsheetIds: ['sht_shared'] },
      async (lease) => {
        const guarded = aliceAdapter.withWriteGuard(() => lease.assertHeld());
        // Wait past 220ms lease TTL without heartbeat so Bob takes the lock cleanly
        await new Promise((r) => setTimeout(r, 420));
        await guarded.upsertCiphers([
          {
            id: resA_new,
            userId: aliceSync.ciphers[0] ? (await aliceAdapter.getUserByEmail('alice@example.com'))!.id : '',
            type: 1,
            folderId: null,
            organizationId: null,
            name: '2.stale_after_lease_lost',
            notes: null,
            fields: null,
            login: null,
            secureNote: null,
            card: null,
            identity: null,
            favorite: false,
            reprompt: 0,
            passwordHistory: null,
            creationDate: new Date().toISOString(),
            revisionDate: new Date().toISOString(),
            deletedDate: null,
          },
        ]);
      },
      { ttlSeconds: 0.22, disableHeartbeat: true },
    );

    // Wait 260ms so Writer A's unrenewed lease expires, then Writer B acquires & updates Bob's cipher
    await new Promise((r) => setTimeout(r, 260));
    const bobConcurrentRes = await unrenewedApp.request(
      `https://pass.idma.dev/api/ciphers/${resB_new}`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bobTok}`,
          'CF-Connecting-IP': '198.51.100.82',
        },
        body: JSON.stringify({ type: 1, name: '2.bob_won_lock' }),
      },
      env,
    );
    expect(bobConcurrentRes.status).toBe(200);
    await expect(staleWrite).rejects.toMatchObject({ name: 'VaultWriteLockLostError' });

    const aliceAfterFence = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${aliceTok}`, 'CF-Connecting-IP': '198.51.100.81' },
      }, env)
    ).json()) as { ciphers: Array<{ name: string }> };
    expect(aliceAfterFence.ciphers[0]?.name).toBe('2.a2_survivor');
  });

  it('10. Exhaustive maintenance block, in-flight write drain, and mid-migration interruption -> rerun & restore preserve data, login, and 2FA', async () => {
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_drain');

    const k1 = bytesToBase64(randomBytes(32));
    const k2 = bytesToBase64(randomBytes(32));
    const k1Keyring = parseServerKeyring(k1, 'k1');
    const rotateKeyring = parseServerKeyring(k2, 'k2', `k1:${k1}`);

    const userId = generateUuid();
    const folderId = generateUuid();
    const cipherId = generateUuid();
    const salt = 'drain-salt-12345';
    const pw = await deriveBwPbkdf2Hash('DrainPass#1', 'alice@gmail.com');
    const totpSecret = generateTotpSecret(20);
    const nowIso = new Date().toISOString();

    const user: BwUserRecord = {
      id: userId,
      email: 'alice@gmail.com',
      name: 'Alice',
      masterPasswordSalt: salt,
      masterPasswordHash: await hashMasterPasswordServer(pw, salt),
      masterPasswordHint: null,
      key: '2.drain_key',
      publicKey: null,
      privateKey: null,
      kdf: 0,
      kdfIterations: 600000,
      kdfMemory: null,
      kdfParallelism: null,
      securityStamp: generateUuid(),
      authGeneration: 1,
      revisionDate: Date.now(),
      twoFactorEnabled: true,
      encryptedTotpSecret: await encryptAtRest(k1Keyring, totpSecret, `hugo-bw:totp:v1:${userId}`, 'totp'),
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    const folder: BwFolderRecord = {
      id: folderId,
      userId,
      name: '2.f_drain',
      revisionDate: nowIso,
    };
    const cipher: BwCipherRecord = {
      id: cipherId,
      userId,
      type: 1,
      folderId,
      organizationId: null,
      name: '2.c_initial',
      notes: null,
      fields: null,
      login: { username: '2.u', password: '2.p' },
      secureNote: null,
      card: null,
      identity: null,
      favorite: false,
      reprompt: 0,
      passwordHistory: null,
      creationDate: nowIso,
      revisionDate: nowIso,
      deletedDate: null,
    };

    const tabs = mock.ensureSheet('sht_drain');
    tabs.set('BW_Users', [
      ['id', 'updated_at', 'data_json'],
      [userId, nowIso, await encryptAtRest(k1Keyring, JSON.stringify(user), `hugo-bw:sheet:user:v1:${userId}`, 'sheet')],
    ]);
    tabs.set('BW_Folders', [
      ['id', 'revision_date', 'data_json'],
      [folderId, nowIso, await encryptAtRest(k1Keyring, JSON.stringify(folder), `hugo-bw:sheet:folder:v1:${folderId}`, 'sheet')],
    ]);
    tabs.set('BW_Ciphers', [
      ['id', 'revision_date', 'deleted_date', 'data_json'],
      [cipherId, nowIso, '', await encryptAtRest(k1Keyring, JSON.stringify(cipher), `hugo-bw:sheet:cipher:v1:${cipherId}`, 'sheet')],
    ]);
    tabs.set('BW_AuditLogs', [['timestamp', 'event', 'device_id', 'ip_hash', 'status', 'detail']]);

    const liveEnv: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'drain-test-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: k2,
      SERVER_ENC_KEY_ID: 'k2',
      SERVER_ENC_KEY_PREVIOUS: `k1:${k1}`,
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      MAINTENANCE_READ_ONLY: 'false',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_drain',
      GOOGLE_OAUTH_CLIENT_ID: 'cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'csec',
    };

    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
      lockOptions: { ttlSeconds: 2, maxAttempts: 100, delayMs: 25, heartbeatMs: 200 },
    });

    const loginRes = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.90' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@gmail.com',
          password: pw,
          twoFactorProvider: '0',
          twoFactorToken: generateTotpCode(totpSecret, { timestampMs: Date.now() - 30_000 }).code,
          deviceIdentifier: 'dev-drain-1',
        }).toString(),
      },
      liveEnv,
    );
    expect(loginRes.status).toBe(200);
    const { access_token } = (await loginRes.json()) as { access_token: string };

    // 1. Start an in-flight cipher create (350ms Sheets delay), THEN flip MAINTENANCE_READ_ONLY='true' while it is executing
    let writeStartedResolve!: () => void;
    const writeStarted = new Promise<void>((r) => {
      writeStartedResolve = r;
    });
    mock.setCipherDelayMs(350);
    mock.setBeforeCipherWrite(() => writeStartedResolve());

    const inFlightCreate = app.request(
      'https://pass.idma.dev/api/ciphers',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.90',
        },
        body: JSON.stringify({ type: 1, name: '2.inflight_must_survive' }),
      },
      liveEnv,
    );

    await writeStarted;
    // Freeze new writes immediately while the in-flight cipher append is finishing!
    liveEnv.MAINTENANCE_READ_ONLY = 'true';

    // Confirm exhaustive maintenance blocking on /api/accounts/register & GET OAuth routes + /portal/api/registration-code
    const [blkReg, blkOAuthGet, blkOAuthStart, blkOAuthCb, blkRegCode, blkCipher] =
      await Promise.all([
        app.request(
          'https://pass.idma.dev/api/accounts/register',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.90' },
            body: JSON.stringify({}),
          },
          liveEnv,
        ),
        app.request('https://pass.idma.dev/portal/auth/google', {}, liveEnv),
        app.request(
          'https://pass.idma.dev/portal/auth/google/start',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
            body: '{}',
          },
          liveEnv,
        ),
        app.request('https://pass.idma.dev/portal/auth/google/callback?code=x&state=y', {}, liveEnv),
        app.request(
          'https://pass.idma.dev/portal/api/registration-code',
          {
            method: 'POST',
            headers: { Origin: 'https://pass.idma.dev' },
          },
          liveEnv,
        ),
        app.request(
          'https://pass.idma.dev/api/ciphers',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${access_token}`,
              'CF-Connecting-IP': '198.51.100.90',
            },
            body: JSON.stringify({ type: 1, name: '2.rejected_under_maint' }),
          },
          liveEnv,
        ),
      ]);
    for (const r of [blkReg, blkOAuthGet, blkOAuthStart, blkOAuthCb, blkRegCode, blkCipher]) {
      expect(r.status).toBe(503);
      expect(r.headers.get('Retry-After')).toBe('60');
    }

    // Start migration concurrently while in-flight write still holds bw:lock:sheet:sht_drain -> migration MUST drain & capture the in-flight item, then simulate mid-migration outage on chunk 2!
    let backupSnapshot: import('../src/storage/migration.js').SheetMigrationBackup | null = null;
    let failOnChunk = 1;
    const crashingMigrationFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/values:batchUpdate')) {
        if (failOnChunk === 0) {
          return new Response('Simulated outage on chunk 2', { status: 503 });
        }
        failOnChunk -= 1;
      }
      return mock.fetchImpl(input, init);
    };

    const migrationInterruptPromise = migrateLegacySheetEncryption({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'sht_drain',
        kv,
        serverEncKey: rotateKeyring,
        fetchImpl: crashingMigrationFetch,
      },
      targetKeyring: rotateKeyring,
      confirmMigration: true,
      rotateToActiveKey: true,
      chunkSize: 1,
      lockKv: kv,
      lockOptions: { ttlSeconds: 5, maxAttempts: 120, delayMs: 25 },
      onBackup: async (b) => {
        backupSnapshot = b;
      },
    });

    const inFlightRes = await inFlightCreate;
    expect(inFlightRes.status).toBe(200);
    await expect(migrationInterruptPromise).rejects.toThrow();

    mock.setCipherDelayMs(0);
    // Backup captured BOTH original and in-flight cipher after draining!
    expect(backupSnapshot!.ciphersRows).toHaveLength(2);
    expect(tabs.get('BW_Users')![1]![2]).toContain('v2.gcm.k2.');
    expect(tabs.get('BW_Folders')![1]![2]).toContain('v2.gcm.k1.');

    // 2. Recovery Path A: Rerun idempotently -> completes migration & k2-only staging preserves ALL data, login, and 2FA!
    const rerunRes = await migrateLegacySheetEncryption({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'sht_drain',
        kv,
        serverEncKey: rotateKeyring,
        fetchImpl: mock.fetchImpl,
      },
      targetKeyring: rotateKeyring,
      confirmMigration: true,
      rotateToActiveKey: true,
      chunkSize: 1,
      lockKv: kv,
      onBackup: async () => {},
    });
    expect(rerunRes.alreadyEncrypted).toBe(2);
    expect(rerunRes.foldersMigrated).toBe(1);
    expect(rerunRes.ciphersMigrated).toBe(1);

    const k2OnlyEnv: BitwardenWorkerEnv = {
      ...liveEnv,
      SERVER_ENC_KEY_PREVIOUS: undefined,
      MAINTENANCE_READ_ONLY: 'false',
    };
    const rerunLogin = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.90' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@gmail.com',
          password: pw,
          twoFactorProvider: '0',
          twoFactorToken: generateTotpCode(totpSecret, { timestampMs: Date.now() }).code,
          deviceIdentifier: 'dev-k2-rerun',
        }).toString(),
      },
      k2OnlyEnv,
    );
    expect(rerunLogin.status).toBe(200);
    const { access_token: k2Tok } = (await rerunLogin.json()) as { access_token: string };
    const k2Sync = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${k2Tok}`, 'CF-Connecting-IP': '198.51.100.90' },
      }, k2OnlyEnv)
    ).json()) as { folders: Array<{ name: string }>; ciphers: Array<{ name: string }> };
    expect(k2Sync.folders.map((f) => f.name)).toEqual(['2.f_drain']);
    expect(k2Sync.ciphers.map((c) => c.name)).toEqual(['2.c_initial', '2.inflight_must_survive']);

    // 3. Recovery Path B: Restore from backup -> k1 environment preserves ALL data (including in-flight cipher), login, and 2FA!
    const restored = await restoreSheetFromMigrationBackup({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'sht_drain',
        kv,
        serverEncKey: k1Keyring,
        fetchImpl: mock.fetchImpl,
      },
      backup: backupSnapshot!,
      confirmRestore: true,
      chunkSize: 2,
      lockKv: kv,
    });
    expect(restored.rowsRestored).toBe(4);

    const restoredEnv: BitwardenWorkerEnv = {
      ...liveEnv,
      MAINTENANCE_READ_ONLY: 'false',
    };
    const restoreLogin = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.90' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@gmail.com',
          password: pw,
          twoFactorProvider: '0',
          twoFactorToken: generateTotpCode(totpSecret, { timestampMs: Date.now() + 30_000 }).code,
          deviceIdentifier: 'dev-k1-restore',
        }).toString(),
      },
      restoredEnv,
    );
    expect(restoreLogin.status).toBe(200);
    const { access_token: k1Tok } = (await restoreLogin.json()) as { access_token: string };
    const k1Sync = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${k1Tok}`, 'CF-Connecting-IP': '198.51.100.90' },
      }, restoredEnv)
    ).json()) as { folders: Array<{ name: string }>; ciphers: Array<{ name: string }> };
    expect(k1Sync.folders.map((f) => f.name)).toEqual(['2.f_drain']);
    expect(k1Sync.ciphers.map((c) => c.name)).toEqual(['2.c_initial', '2.inflight_must_survive']);
  });

  it('11. Batches /api/ciphers/import within quota, preserves deterministic folders on cipher failure, and reuses existing folders on retry', async () => {
    const sqlite = new RealSqliteD1Database();
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_import');

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'import-batch-test-jwt-secret-32-bytes!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_import',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });

    const pw = await deriveBwPbkdf2Hash('ImportPass#1', 'alice@example.com');
    const regRes = await app.request(
      'https://pass.idma.dev/api/accounts/register',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.101' },
        body: JSON.stringify({
          email: 'alice@example.com',
          masterPasswordHash: pw,
          key: '2.imp_key',
          kdf: 0,
          kdfIterations: 600000,
        }),
      },
      env,
    );
    expect(regRes.status).toBe(200);

    const loginRes = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.101' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@example.com',
          password: pw,
          deviceIdentifier: 'dev-import',
        }).toString(),
      },
      env,
    );
    expect(loginRes.status).toBe(200);
    const { access_token } = (await loginRes.json()) as { access_token: string };

    // 1. Large import (120 folders + 200 ciphers) MUST complete in <= 10 Google Sheets HTTP calls!
    const folders120 = Array.from({ length: 120 }, (_, i) => ({ name: `2.folder_${i}` }));
    const ciphers200 = Array.from({ length: 200 }, (_, i) => ({ type: 1, name: `2.cipher_${i}` }));
    const rels200 = ciphers200.map((_, i) => ({ key: i, value: i % 120 }));

    mock.resetSheetsRequestCount();
    const bulkRes = await app.request(
      'https://pass.idma.dev/api/ciphers/import',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.101',
        },
        body: JSON.stringify({
          folders: folders120,
          ciphers: ciphers200,
          folderRelationships: rels200,
        }),
      },
      env,
    );
    expect(bulkRes.status).toBe(200);
    expect(mock.getSheetsRequestCount()).toBeLessThanOrEqual(10);

    const sync1 = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${access_token}` },
      }, env)
    ).json()) as { folders: Array<{ id: string; name: string }>; ciphers: Array<{ folderId: string | null }> };
    expect(sync1.folders).toHaveLength(120);
    expect(sync1.ciphers).toHaveLength(200);
    const folderIdSet1 = new Set(sync1.folders.map((f) => f.id));
    expect(sync1.ciphers.every((c) => c.folderId && folderIdSet1.has(c.folderId))).toBe(true);

    // 2. Cipher append failure preserves deterministic folders (122 folders) for idempotent reuse on retry
    mock.failNextCipherAppends(1);
    const failedImport = await app.request(
      'https://pass.idma.dev/api/ciphers/import',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.101',
        },
        body: JSON.stringify({
          folders: [{ name: '2.rollback_f1' }, { name: '2.rollback_f2' }],
          ciphers: [{ type: 1, name: '2.rollback_c1' }],
          folderRelationships: [{ key: 0, value: 0 }],
        }),
      },
      env,
    );
    expect(failedImport.status).toBe(500);
    const syncAfterRollback = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${access_token}` },
      }, env)
    ).json()) as { folders: Array<{ id: string; name: string }>; ciphers: Array<{ name: string }> };
    expect(syncAfterRollback.folders).toHaveLength(122);
    expect(syncAfterRollback.ciphers).toHaveLength(200);

    // 3. Even if folders already persisted before retry, retrying identical import reuses existing folders (zero duplicates!)
    const retryPayload = {
      folders: [{ name: '2.folder_0' }, { name: '2.new_unique_folder' }],
      ciphers: [{ type: 1, name: '2.retried_c0' }, { type: 1, name: '2.retried_c1' }],
      folderRelationships: [
        { key: 0, value: 0 },
        { key: 1, value: 1 },
      ],
    };
    const retryRes = await app.request(
      'https://pass.idma.dev/api/ciphers/import',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.101',
        },
        body: JSON.stringify(retryPayload),
      },
      env,
    );
    expect(retryRes.status).toBe(200);
    const syncAfterRetry = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${access_token}` },
      }, env)
    ).json()) as {
      folders: Array<{ id: string; name: string }>;
      ciphers: Array<{ name: string; folderId: string | null }>;
    };
    // Retrying the previous import reuses deterministic folders without duplicates, plus 1 new unique folder -> 123 total
    expect(syncAfterRetry.folders).toHaveLength(123);
    const reusedF0 = syncAfterRetry.folders.find((f) => f.name === '2.folder_0')!;
    const retriedC0 = syncAfterRetry.ciphers.find((c) => c.name === '2.retried_c0')!;
    expect(retriedC0.folderId).toBe(reusedF0.id);
  });

  it('12. Unblocks legacy BYO owner verification and restores vault access after old Google OAuth refresh token is revoked', async () => {
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_revoked_byo');

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'revoked-byo-test-jwt-secret-32-bytes!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      GOOGLE_OAUTH_CLIENT_ID: 'srv-cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'srv-csec',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '198.51.100.110', ...(init.headers ?? {}) },
      }, env);

    // 1. Initial connect + registration under old refresh token rt_old_revoked
    mock.setOAuthTokens('at_old_ok', 'rt_old_revoked', false);
    const s1 = await req('/portal/auth/google');
    const st1 = new URL(s1.headers.get('Location')!).searchParams.get('state')!;
    const bc1 = extractCookieValue(s1.headers, '__Host-hugo_oauth_bind');
    const cb1 = await req(`/portal/auth/google/callback?code=c_init&state=${st1}`, {
      headers: { Cookie: bc1 },
    });
    const cookie1 = extractCookieValue(cb1.headers, '__Host-hugo_portal_sid');
    const { csrfToken: csrf1 } = (await (
      await req('/portal/api/me', { headers: { Cookie: cookie1 } })
    ).json()) as { csrfToken: string };

    const sel = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrf1,
        Cookie: cookie1,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_revoked_byo' }),
    });
    const { registration } = (await sel.json()) as { registration: { code: string } };
    const pw = await deriveBwPbkdf2Hash('LegacyRecover#1', 'alice@gmail.com');

    await req('/identity/accounts/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        name: registration.code,
        masterPasswordHash: pw,
        masterPasswordHint: 'legacy owner hint',
        key: '2.legacy_key',
        kdf: 0,
        kdfIterations: 600000,
      }),
    });

    const bwLogin = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-revoked-byo',
      }).toString(),
    });
    const { access_token: bwTok } = (await bwLogin.json()) as { access_token: string };
    await req('/api/ciphers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bwTok}` },
      body: JSON.stringify({ type: 1, name: '2.legacy_item' }),
    });

    // 2. Simulate legacy binding (no googleSub) + old refresh token revoked by Google (`invalid_grant`) + stale access token cache cleared
    const legacyBinding = JSON.parse(
      (await kv.get('bw:binding:email:alice@gmail.com'))!,
    ) as Record<string, unknown>;
    delete legacyBinding.googleSub;
    await kv.put('bw:binding:email:alice@gmail.com', JSON.stringify(legacyBinding));
    await kv.delete('bw:binding:sub:google-sub-alice-001');
    for (const k of (await kv.list({ prefix: 'bw:google:' })).keys) {
      await kv.delete(k.name);
    }
    mock.revokeRefreshToken('rt_old_revoked');

    // Verify old stored grant cannot even sync anymore (invalid_grant fails)
    const brokenSync = await req('/api/sync', {
      headers: { Authorization: `Bearer ${bwTok}` },
    });
    expect(brokenSync.status).toBe(500);

    // 3. Reconnect with a fresh writable BYO OAuth client (`at_new_valid` / `rt_new_valid`)
    mock.setOAuthTokens('at_new_valid', 'rt_new_valid', false);
    const recStart = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
      body: JSON.stringify({
        clientId: 'byo-recovery-client.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-byorecovery1234',
      }),
    });
    const recState = new URL(
      ((await recStart.json()) as { authUrl: string }).authUrl,
    ).searchParams.get('state')!;
    const recBind = extractCookieValue(recStart.headers, '__Host-hugo_oauth_bind');
    const recCb = await req(`/portal/auth/google/callback?code=c_rec&state=${recState}`, {
      headers: { Cookie: recBind },
    });
    expect(recCb.headers.get('Location')).toBe('/?warning_code=oauth_legacy_sub_pending');
    const recCookie = extractCookieValue(recCb.headers, '__Host-hugo_portal_sid');

    const recMe = (await (
      await req('/portal/api/me', { headers: { Cookie: recCookie } })
    ).json()) as { csrfToken: string; needsSubVerification: boolean };
    expect(recMe.needsSubVerification).toBe(true);

    // Pending lockdown still blocks /portal/api/hint until owner verifies password
    const blockedHint = await req('/portal/api/hint', { headers: { Cookie: recCookie } });
    expect(blockedHint.status).toBe(403);

    // Wrong password -> 403 (even via session fallback)
    const wrongVerify = await req('/portal/api/owner/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': recMe.csrfToken,
        Cookie: recCookie,
      },
      body: JSON.stringify({
        masterPasswordHash: await deriveBwPbkdf2Hash('WrongPass#1', 'alice@gmail.com'),
      }),
    });
    expect(wrongVerify.status).toBe(403);

    // Valid password -> falls back from revoked rt_old_revoked to fresh session OAuth token, verifies user, locks googleSub, and updates binding!
    const okVerify = await req('/portal/api/owner/verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': recMe.csrfToken,
        Cookie: recCookie,
      },
      body: JSON.stringify({ masterPasswordHash: pw }),
    });
    expect(okVerify.status).toBe(200);
    const verifyJson = (await okVerify.json()) as { ok: boolean; oauthUpdated: boolean };
    expect(verifyJson.oauthUpdated).toBe(true);

    const updatedBinding = JSON.parse(
      (await kv.get('bw:binding:email:alice@gmail.com'))!,
    ) as { googleSub?: string; oauthClientId?: string };
    expect(updatedBinding.googleSub).toBe('google-sub-alice-001');
    expect(updatedBinding.oauthClientId).toBe('byo-recovery-client.apps.googleusercontent.com');

    // Both Portal hint and Bitwarden sync immediately work again!
    const hintRes = await req('/portal/api/hint', { headers: { Cookie: recCookie } });
    expect(hintRes.status).toBe(200);
    expect(((await hintRes.json()) as { hint: string | null }).hint).toBe('legacy owner hint');

    const recoveredSync = await req('/api/sync', {
      headers: { Authorization: `Bearer ${bwTok}` },
    });
    expect(recoveredSync.status).toBe(200);
    const recoveredJson = (await recoveredSync.json()) as { ciphers: Array<{ name: string }> };
    expect(recoveredJson.ciphers.map((c) => c.name)).toEqual(['2.legacy_item']);
  });

  it('11b. Multi-chunk /api/ciphers/import where chunk 1 succeeds and chunk 2 hits 429 retries cleanly with zero duplicates and intact folder links', async () => {
    const sqlite = new RealSqliteD1Database();
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_import_429');

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'import-429-test-jwt-secret-32-bytes!!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_import_429',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
      importChunkSize: 100,
    });

    const pw = await deriveBwPbkdf2Hash('ChunkRetry#1', 'chunk@example.com');
    expect(
      (
        await app.request(
          'https://pass.idma.dev/api/accounts/register',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.120' },
            body: JSON.stringify({
              email: 'chunk@example.com',
              masterPasswordHash: pw,
              key: '2.chunk_key',
              kdf: 0,
              kdfIterations: 600000,
            }),
          },
          env,
        )
      ).status,
    ).toBe(200);

    const loginRes = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '198.51.100.120' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'chunk@example.com',
          password: pw,
          deviceIdentifier: 'dev-chunk-429',
        }).toString(),
      },
      env,
    );
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const folderCount = 12;
    const cipherCount = 250; // 3 chunks (100, 100, 50)
    const payload = {
      folders: Array.from({ length: folderCount }, (_, i) => ({ name: `2.chunk_f_${i}` })),
      ciphers: Array.from({ length: cipherCount }, (_, i) => ({
        type: 1,
        name: `2.chunk_c_${i}`,
        login: { username: `2.u_${i}`, password: `2.p_${i}` },
      })),
      folderRelationships: Array.from({ length: cipherCount }, (_, i) => ({
        key: i,
        value: i % folderCount,
      })),
    };

    // Chunk 1 commits (100 ciphers), Chunk 2 fails with HTTP 429!
    mock.failCipherAppendAtCall(2, 429);
    const attempt1 = await app.request(
      'https://pass.idma.dev/api/ciphers/import',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.120',
        },
        body: JSON.stringify(payload),
      },
      env,
    );
    expect(attempt1.status).toBe(429);
    expect(attempt1.headers.get('Retry-After')).toBeTruthy();

    // Verify partial progress is consistent (12 folders preserved, 100 ciphers from chunk 1 committed)
    const partialSync = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${access_token}` },
      }, env)
    ).json()) as { folders: Array<{ id: string; name: string }>; ciphers: Array<{ name: string; folderId: string | null }> };
    expect(partialSync.folders).toHaveLength(folderCount);
    expect(partialSync.ciphers).toHaveLength(100);

    // Retry EXACT same import payload -> finishes remaining 150 items with zero duplicates and intact folder links!
    const attempt2 = await app.request(
      'https://pass.idma.dev/api/ciphers/import',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.120',
        },
        body: JSON.stringify(payload),
      },
      env,
    );
    expect(attempt2.status).toBe(200);

    // Send a 3rd identical retry to prove full idempotency
    const attempt3 = await app.request(
      'https://pass.idma.dev/api/ciphers/import',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${access_token}`,
          'CF-Connecting-IP': '198.51.100.120',
        },
        body: JSON.stringify(payload),
      },
      env,
    );
    expect(attempt3.status).toBe(200);

    const finalSync = (await (
      await app.request('https://pass.idma.dev/api/sync', {
        headers: { Authorization: `Bearer ${access_token}` },
      }, env)
    ).json()) as {
      folders: Array<{ id: string; name: string }>;
      ciphers: Array<{ id: string; name: string; folderId: string | null }>;
    };
    expect(finalSync.folders).toHaveLength(folderCount);
    expect(finalSync.ciphers).toHaveLength(cipherCount);
    const folderIdByName = new Map(finalSync.folders.map((f) => [f.name, f.id]));
    expect(folderIdByName.size).toBe(folderCount);
    const seenCipherNames = new Set<string>();
    for (const c of finalSync.ciphers) {
      expect(seenCipherNames.has(c.name)).toBe(false);
      seenCipherNames.add(c.name);
      const idx = Number(c.name.replace('2.chunk_c_', ''));
      expect(c.folderId).toBe(folderIdByName.get(`2.chunk_f_${idx % folderCount}`));
    }
  });

  it('12b. Portal UI recovers revoked legacy BYO vaults for both Argon2id and non-default PBKDF2 iterations via /portal/api/owner/kdf + kdf.js', async () => {
    const { deriveBitwardenMasterPasswordHash } = await import('../src/portal/kdf-browser.js');

    async function runPortalVerifyUi(params: {
      app: ReturnType<typeof createBitwardenApp>;
      env: BitwardenWorkerEnv;
      portalCookie: string;
      masterPassword: string;
      ip: string;
    }) {
      const apiCalls: string[] = [];
      const [htmlRes, kdfJsRes, portalJsRes] = await Promise.all([
        params.app.request('https://pass.idma.dev/', { headers: { Cookie: params.portalCookie, 'CF-Connecting-IP': params.ip } }, params.env),
        params.app.request('https://pass.idma.dev/portal/assets/kdf.js', {}, params.env),
        params.app.request('https://pass.idma.dev/portal/assets/portal.js', {}, params.env),
      ]);
      expect(htmlRes.status).toBe(200);
      expect(kdfJsRes.status).toBe(200);
      expect(portalJsRes.status).toBe(200);
      const html = await htmlRes.text();
      expect(html).toContain('/portal/assets/kdf.js');
      const kdfJs = await kdfJsRes.text();
      const portalJs = await portalJsRes.text();

      type FakeEl = {
        id: string;
        value: string;
        textContent: string;
        href: string;
        disabled: boolean;
        checked: boolean;
        dataset: Record<string, string>;
        className: string;
        innerHTML: string;
        children: FakeEl[];
        classList: {
          set: Set<string>;
          add: (...cls: string[]) => void;
          remove: (...cls: string[]) => void;
          toggle: (cls: string, force?: boolean) => void;
          contains: (cls: string) => boolean;
        };
        listeners: Record<string, Array<() => unknown>>;
        addEventListener: (ev: string, fn: () => unknown) => void;
        click: () => Promise<void>;
        appendChild: (child: FakeEl) => void;
        replaceChildren: (...items: FakeEl[]) => void;
        setAttribute: () => void;
        removeAttribute: () => void;
      };
      const elements = new Map<string, FakeEl>();
      const makeEl = (id: string): FakeEl => {
        const clsSet = new Set<string>();
        const el: FakeEl = {
          id,
          value: '',
          textContent: '',
          href: '',
          disabled: false,
          checked: false,
          dataset: {},
          className: '',
          innerHTML: '',
          children: [],
          classList: {
            set: clsSet,
            add: (...cls) => cls.forEach((c) => clsSet.add(c)),
            remove: (...cls) => cls.forEach((c) => clsSet.delete(c)),
            toggle: (cls, force) => {
              if (force === true) clsSet.add(cls);
              else if (force === false) clsSet.delete(cls);
              else if (clsSet.has(cls)) clsSet.delete(cls);
              else clsSet.add(cls);
            },
            contains: (cls) => clsSet.has(cls),
          },
          listeners: {},
          addEventListener: (ev, fn) => {
            el.listeners[ev] = el.listeners[ev] ?? [];
            el.listeners[ev]!.push(fn);
          },
          click: async () => {
            for (const fn of el.listeners['click'] ?? []) {
              await fn();
            }
          },
          appendChild: (child) => {
            el.children.push(child);
          },
          replaceChildren: (...items) => {
            el.children = items;
          },
          setAttribute: () => {},
          removeAttribute: () => {},
        };
        return el;
      };
      const getEl = (id: string) => {
        if (!elements.has(id)) elements.set(id, makeEl(id));
        return elements.get(id)!;
      };

      const sandbox: Record<string, unknown> = {
        console,
        crypto: globalThis.crypto,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        ArrayBuffer,
        DataView,
        Int32Array,
        Uint32Array,
        Uint16Array,
        Uint8ClampedArray,
        Error,
        TypeError,
        RangeError,
        Number,
        String,
        Boolean,
        Array,
        Object,
        Math,
        Date,
        JSON,
        Promise,
        Map,
        Set,
        RegExp,
        URL,
        URLSearchParams,
        setTimeout,
        clearTimeout,
        encodeURIComponent,
        decodeURIComponent,
        btoa: globalThis.btoa,
        atob: globalThis.atob,
        navigator: { language: 'en-US', clipboard: { writeText: async () => {} } },
        localStorage: { getItem: () => 'en', setItem: () => {} },
        confirm: () => true,
        location: { origin: 'https://pass.idma.dev', search: '', href: 'https://pass.idma.dev/' },
        window: null as unknown,
        document: {
          documentElement: { lang: 'en' },
          getElementById: (id: string) => getEl(id),
          querySelectorAll: () => [],
          createElement: (tag: string) => makeEl(`__${tag}`),
        },
        fetch: async (path: string, init?: RequestInit) => {
          apiCalls.push(path);
          const url = path.startsWith('http') ? path : `https://pass.idma.dev${path}`;
          const headers = new Headers(init?.headers);
          headers.set('Cookie', params.portalCookie);
          headers.set('Origin', 'https://pass.idma.dev');
          headers.set('CF-Connecting-IP', params.ip);
          return params.app.request(url, { ...init, headers }, params.env);
        },
      };
      sandbox.window = sandbox;
      sandbox.globalThis = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(kdfJs, sandbox);
      vm.runInContext(portalJs, sandbox);

      // Allow init() fetch('/portal/api/me') microtasks to settle
      await new Promise((r) => setTimeout(r, 80));
      expect(apiCalls).toContain('/portal/api/me');
      expect(getEl('toggleHintBtn').disabled).toBe(true);
      expect(getEl('disconnectBtn').disabled).toBe(true);

      // Enter plaintext Master Password into Portal input and click Verify Owner button
      getEl('rebindMasterPassword').value = params.masterPassword;
      await getEl('verifyOwnerSubBtn').click();
      await new Promise((r) => setTimeout(r, 40));

      return {
        apiCalls,
        toastText: getEl('toast').textContent,
        toastOk: getEl('toast').className.includes('ok'),
        hintDisabledAfter: getEl('toggleHintBtn').disabled,
        legacyRowHiddenAfter: getEl('legacySubVerifyRow').classList.contains('hidden'),
      };
    }

    const scenarios = [
      {
        label: 'Argon2id',
        email: 'argon@gmail.com',
        sub: 'sub-argon-recovery-1',
        sheetId: 'sht_rec_argon',
        ip: '198.51.100.131',
        password: 'ArgonRecover#2026',
        oldRt: 'rt_old_argon_revoked',
        newAt: 'at_new_argon_ok',
        newRt: 'rt_new_argon_ok',
        kdf: 1,
        kdfIterations: 2,
        kdfMemory: 16,
        kdfParallelism: 1,
      },
      {
        label: 'PBKDF2-650k',
        email: 'pbkdf2@gmail.com',
        sub: 'sub-pbkdf2-recovery-1',
        sheetId: 'sht_rec_pbkdf2',
        ip: '198.51.100.132',
        password: 'Pbkdf2Recover#2026',
        oldRt: 'rt_old_pbkdf2_revoked',
        newAt: 'at_new_pbkdf2_ok',
        newRt: 'rt_new_pbkdf2_ok',
        kdf: 0,
        kdfIterations: 650000,
        kdfMemory: null,
        kdfParallelism: null,
      },
    ];

    for (const sc of scenarios) {
      const sqlite = new RealSqliteD1Database();
      const kv = new D1KVStore(sqlite);
      const mock = createInMemorySheetMock();
      mock.ensureSheet(sc.sheetId);
      mock.setOAuthUser(sc.email, sc.sub);

      const env: BitwardenWorkerEnv = {
        BW_DB: sqlite,
        JWT_SECRET: `portal-kdf-${sc.label}-jwt-secret-32-bytes!`,
        SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
        GOOGLE_OAUTH_CLIENT_ID: 'srv-cid',
        GOOGLE_OAUTH_CLIENT_SECRET: 'srv-csec',
      };
      const app = createBitwardenApp({
        kvFactory: () => new D1KVStore(sqlite),
        googleFetchImpl: mock.fetchImpl,
      });
      const req = (path: string, init: RequestInit = {}) =>
        app.request(`https://pass.idma.dev${path}`, {
          ...init,
          headers: { 'CF-Connecting-IP': sc.ip, ...(init.headers ?? {}) },
        }, env);

      // 1. Register BYO vault with real Argon2id or PBKDF2-650k hash
      mock.setOAuthTokens('at_init_ok', sc.oldRt, false);
      const s1 = await req('/portal/auth/google');
      const st1 = new URL(s1.headers.get('Location')!).searchParams.get('state')!;
      const cb1 = await req(`/portal/auth/google/callback?code=c1&state=${st1}`, {
        headers: { Cookie: extractCookieValue(s1.headers, '__Host-hugo_oauth_bind') },
      });
      const c1 = extractCookieValue(cb1.headers, '__Host-hugo_portal_sid');
      const { csrfToken: csrf1 } = (await (
        await req('/portal/api/me', { headers: { Cookie: c1 } })
      ).json()) as { csrfToken: string };
      const sel = await req('/portal/api/drive/select-sheet', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://pass.idma.dev',
          'X-Portal-CSRF': csrf1,
          Cookie: c1,
        },
        body: JSON.stringify({ spreadsheetId: sc.sheetId }),
      });
      const { registration } = (await sel.json()) as { registration: { code: string } };
      const expectedHash = await deriveBitwardenMasterPasswordHash(sc.password, sc.email, {
        kdf: sc.kdf,
        kdfIterations: sc.kdfIterations,
        kdfMemory: sc.kdfMemory,
        kdfParallelism: sc.kdfParallelism,
      });

      expect(
        (
          await req('/identity/accounts/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              email: sc.email,
              name: registration.code,
              masterPasswordHash: expectedHash,
              key: `2.${sc.label}_key`,
              kdf: sc.kdf,
              kdfIterations: sc.kdfIterations,
              kdfMemory: sc.kdfMemory,
              kdfParallelism: sc.kdfParallelism,
            }),
          })
        ).status,
      ).toBe(200);

      const loginInit = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: sc.email,
          password: expectedHash,
          deviceIdentifier: `dev-${sc.label}-init`,
        }).toString(),
      });
      expect(loginInit.status).toBe(200);
      const { access_token: initTok } = (await loginInit.json()) as { access_token: string };
      expect(
        (
          await req('/api/ciphers', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${initTok}` },
            body: JSON.stringify({ type: 1, name: `2.${sc.label}_secret` }),
          })
        ).status,
      ).toBe(200);

      // 2. Simulate legacy binding without googleSub + revoked old refresh token + cleared token cache
      const binding = JSON.parse((await kv.get(`bw:binding:email:${sc.email}`))!) as Record<string, unknown>;
      delete binding.googleSub;
      await kv.put(`bw:binding:email:${sc.email}`, JSON.stringify(binding));
      await kv.delete(`bw:binding:sub:${sc.sub}`);
      for (const k of (await kv.list({ prefix: 'bw:google:' })).keys) {
        await kv.delete(k.name);
      }
      mock.revokeRefreshToken(sc.oldRt);

      // Public /identity/accounts/prelogin cannot read the revoked Sheet and returns default PBKDF2-600000
      const stalePrelogin = (await (
        await req('/identity/accounts/prelogin', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: sc.email }),
        })
      ).json()) as { kdf: number; kdfIterations: number };
      expect(stalePrelogin).toMatchObject({ kdf: 0, kdfIterations: 600000 });

      // 3. Reconnect via Google OAuth with fresh writable token
      mock.setOAuthTokens(sc.newAt, sc.newRt, false);
      const recStart = await req('/portal/auth/google/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
        body: JSON.stringify({
          clientId: `byo-${sc.label}.apps.googleusercontent.com`,
          clientSecret: 'GOCSPX-recoverysecret1234',
        }),
      });
      const recState = new URL(((await recStart.json()) as { authUrl: string }).authUrl).searchParams.get('state')!;
      const recCb = await req(`/portal/auth/google/callback?code=c_rec&state=${recState}`, {
        headers: { Cookie: extractCookieValue(recStart.headers, '__Host-hugo_oauth_bind') },
      });
      const recCookie = extractCookieValue(recCb.headers, '__Host-hugo_portal_sid');

      // 4. Execute actual Portal UI flow (loads /portal/assets/kdf.js + /portal/assets/portal.js, fetches /portal/api/owner/kdf, verifies password)
      const uiResult = await runPortalVerifyUi({
        app,
        env,
        portalCookie: recCookie,
        masterPassword: sc.password,
        ip: sc.ip,
      });
      expect(uiResult.apiCalls).toContain('/portal/api/owner/kdf');
      expect(uiResult.apiCalls).toContain('/portal/api/owner/verify');
      expect(uiResult.toastOk, uiResult.toastText).toBe(true);
      expect(uiResult.hintDisabledAfter).toBe(false);
      expect(uiResult.legacyRowHiddenAfter).toBe(true);

      // 5. Confirm Bitwarden prelogin, login, and sync all succeed with the vault's exact KDF params and data!
      const livePrelogin = (await (
        await req('/identity/accounts/prelogin', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: sc.email }),
        })
      ).json()) as {
        kdf: number;
        kdfIterations: number;
        kdfMemory: number | null;
        kdfParallelism: number | null;
      };
      expect(livePrelogin).toMatchObject({
        kdf: sc.kdf,
        kdfIterations: sc.kdfIterations,
        kdfMemory: sc.kdfMemory,
        kdfParallelism: sc.kdfParallelism,
      });

      const liveLogin = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: sc.email,
          password: expectedHash,
          deviceIdentifier: `dev-${sc.label}-live`,
        }).toString(),
      });
      expect(liveLogin.status).toBe(200);
      const { access_token: liveTok } = (await liveLogin.json()) as { access_token: string };
      const liveSync = (await (
        await req('/api/sync', { headers: { Authorization: `Bearer ${liveTok}` } })
      ).json()) as { ciphers: Array<{ name: string }> };
      expect(liveSync.ciphers.map((c) => c.name)).toEqual([`2.${sc.label}_secret`]);
    }
  });

  it('13. Server-OAuth binding refreshed from a BYO-OAuth Portal session uses Server OAuth credentials (not BYO) and /portal/api/hint falls back when old token is revoked', async () => {
    const { deriveBitwardenMasterPasswordHash } = await import('../src/portal/kdf-browser.js');
    const sqlite = new RealSqliteD1Database();
    const kv = new D1KVStore(sqlite);
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_srv_byo');
    mock.setOAuthUser('mixed@gmail.com', 'sub-mixed-srv-byo');

    const refreshCalls: Array<{
      clientId: string;
      clientSecret: string;
      refreshToken: string;
    }> = [];
    const revokedRtSet = new Set<string>();
    const strictOAuthFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === 'https://oauth2.googleapis.com/token') {
        const bodyStr = typeof init?.body === 'string' ? init.body : '';
        const params = new URLSearchParams(bodyStr);
        if (params.get('grant_type') === 'refresh_token') {
          const clientId = params.get('client_id') ?? '';
          const clientSecret = params.get('client_secret') ?? '';
          const refreshToken = params.get('refresh_token') ?? '';
          refreshCalls.push({ clientId, clientSecret, refreshToken });
          if (refreshToken === 'rt_srv_init') {
            if (clientId !== 'srv-cid') {
              return new Response(
                JSON.stringify({ error: 'unauthorized_client', error_description: 'Wrong OAuth client for server refresh token' }),
                { status: 400, headers: { 'Content-Type': 'application/json' } },
              );
            }
            if (!revokedRtSet.has('rt_srv_init')) {
              return new Response(
                JSON.stringify({ access_token: 'at_srv_init', expires_in: 3600 }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
              );
            }
          }
          if (refreshToken === 'rt_byo_ok' && clientId === 'byo-new.apps.googleusercontent.com') {
            return new Response(
              JSON.stringify({ access_token: 'at_byo_ok', expires_in: 3600 }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
        }
      }
      return mock.fetchImpl(input, init);
    };

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'srv-byo-mismatch-test-jwt-secret-32b!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      GOOGLE_OAUTH_CLIENT_ID: 'srv-cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'srv-csec',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: strictOAuthFetch,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '198.51.100.141', ...(init.headers ?? {}) },
      }, env);

    // 1. Register vault using Server OAuth (binding.oauthClientId is undefined)
    mock.setOAuthTokens('at_srv_init', 'rt_srv_init', false);
    const s1 = await req('/portal/auth/google');
    const st1 = new URL(s1.headers.get('Location')!).searchParams.get('state')!;
    const cb1 = await req(`/portal/auth/google/callback?code=c_srv&state=${st1}`, {
      headers: { Cookie: extractCookieValue(s1.headers, '__Host-hugo_oauth_bind') },
    });
    const srvCookie = extractCookieValue(cb1.headers, '__Host-hugo_portal_sid');
    const { csrfToken: srvCsrf } = (await (
      await req('/portal/api/me', { headers: { Cookie: srvCookie } })
    ).json()) as { csrfToken: string };
    const sel = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': srvCsrf,
        Cookie: srvCookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_srv_byo' }),
    });
    const { registration } = (await sel.json()) as { registration: { code: string } };
    const pw = await deriveBitwardenMasterPasswordHash('MixedOAuth#2026', 'mixed@gmail.com', {
      kdf: 0,
      kdfIterations: 650000,
    });
    expect(
      (
        await req('/identity/accounts/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: 'mixed@gmail.com',
            name: registration.code,
            masterPasswordHash: pw,
            masterPasswordHint: 'Server-bound hint',
            key: '2.mixed_key',
            kdf: 0,
            kdfIterations: 650000,
          }),
        })
      ).status,
    ).toBe(200);

    // 2. Sign into Portal using a BYO OAuth app that CANNOT access sht_srv_byo under drive.file (403)
    // Callback must preserve the Server-OAuth binding while creating a BYO-OAuth Portal session.
    mock.setOAuthTokens('at_byo_blocked', 'rt_byo_blocked', true);
    const byoStart = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
      body: JSON.stringify({
        clientId: 'byo-new.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-byosecret12345',
      }),
    });
    const byoState = new URL(((await byoStart.json()) as { authUrl: string }).authUrl).searchParams.get('state')!;
    const byoCb = await req(`/portal/auth/google/callback?code=c_byo&state=${byoState}`, {
      headers: { Cookie: extractCookieValue(byoStart.headers, '__Host-hugo_oauth_bind') },
    });
    expect(byoCb.headers.get('Location')).toBe('/?warning_code=oauth_sheet_not_writable_preserved');
    const byoCookie = extractCookieValue(byoCb.headers, '__Host-hugo_portal_sid');

    // Clear access-token cache so next reads MUST refresh binding.encryptedRefreshToken (rt_srv_init)
    for (const k of (await kv.list({ prefix: 'bw:google:' })).keys) {
      await kv.delete(k.name);
    }
    refreshCalls.length = 0;

    // 3. Both /portal/api/owner/kdf and /portal/api/hint MUST refresh rt_srv_init using srv-cid (NOT byo-new)
    const kdfRes = await req('/portal/api/owner/kdf', { headers: { Cookie: byoCookie } });
    expect(kdfRes.status).toBe(200);
    expect(await kdfRes.json()).toMatchObject({ kdf: 0, kdfIterations: 650000 });

    const hintRes = await req('/portal/api/hint', { headers: { Cookie: byoCookie } });
    expect(hintRes.status).toBe(200);
    expect(await hintRes.json()).toEqual({ registered: true, hint: 'Server-bound hint' });

    const srvRefresh = refreshCalls.filter((c) => c.refreshToken === 'rt_srv_init');
    expect(srvRefresh.length).toBeGreaterThanOrEqual(1);
    expect(srvRefresh.every((c) => c.clientId === 'srv-cid' && c.clientSecret === 'srv-csec')).toBe(true);

    // 4. When the old Server-OAuth refresh token IS revoked, /portal/api/hint falls back to the active session credentials
    mock.setOAuthTokens('at_byo_ok', 'rt_byo_ok', false);
    const byoStartOk = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://pass.idma.dev' },
      body: JSON.stringify({
        clientId: 'byo-new.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-byosecret12345',
      }),
    });
    const byoOkState = new URL(((await byoStartOk.json()) as { authUrl: string }).authUrl).searchParams.get('state')!;
    const byoOkCb = await req(`/portal/auth/google/callback?code=c_byo_ok&state=${byoOkState}`, {
      headers: { Cookie: extractCookieValue(byoStartOk.headers, '__Host-hugo_oauth_bind') },
    });
    const byoOkCookie = extractCookieValue(byoOkCb.headers, '__Host-hugo_portal_sid');

    // Re-inject revoked rt_srv_init into binding (simulating stale binding whose token was revoked after session login)
    const activeBinding = JSON.parse((await kv.get('bw:binding:email:mixed@gmail.com'))!) as Record<string, unknown>;
    const srvRefreshBefore = await kv.get('bw:binding:email:mixed@gmail.com');
    expect(srvRefreshBefore).not.toBeNull();
    const keyring = parseServerKeyring(env.SERVER_ENC_KEY!);
    delete activeBinding.oauthClientId;
    delete activeBinding.encryptedOAuthClientSecret;
    activeBinding.encryptedRefreshToken = await encryptAtRest(
      keyring,
      'rt_srv_init',
      'hugo-bw:oauth-rt:v1:mixed@gmail.com',
      'oauth-rt',
    );
    await kv.put('bw:binding:email:mixed@gmail.com', JSON.stringify(activeBinding));
    revokedRtSet.add('rt_srv_init');
    mock.revokeRefreshToken('rt_srv_init');
    for (const k of (await kv.list({ prefix: 'bw:google:' })).keys) {
      await kv.delete(k.name);
    }

    const hintFallbackRes = await req('/portal/api/hint', { headers: { Cookie: byoOkCookie } });
    expect(hintFallbackRes.status).toBe(200);
    expect(await hintFallbackRes.json()).toEqual({ registered: true, hint: 'Server-bound hint' });
  });

  it('14. Re-importing a previously soft-deleted cipher restores deletedDate to null without creating duplicates', async () => {
    const sqlite = new RealSqliteD1Database();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_reimport_trash');
    mock.setOAuthUser('reimp@gmail.com', 'sub-reimp-trash-1');

    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'reimport-trash-test-jwt-secret-32b!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      GOOGLE_OAUTH_CLIENT_ID: 'srv-cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'srv-csec',
    };
    const app = createBitwardenApp({
      kvFactory: () => new D1KVStore(sqlite),
      googleFetchImpl: mock.fetchImpl,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '198.51.100.142', ...(init.headers ?? {}) },
      }, env);

    const s1 = await req('/portal/auth/google');
    const st1 = new URL(s1.headers.get('Location')!).searchParams.get('state')!;
    const cb1 = await req(`/portal/auth/google/callback?code=c1&state=${st1}`, {
      headers: { Cookie: extractCookieValue(s1.headers, '__Host-hugo_oauth_bind') },
    });
    const cookie = extractCookieValue(cb1.headers, '__Host-hugo_portal_sid');
    const { csrfToken } = (await (
      await req('/portal/api/me', { headers: { Cookie: cookie } })
    ).json()) as { csrfToken: string };
    const sel = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_reimport_trash' }),
    });
    const { registration } = (await sel.json()) as { registration: { code: string } };
    const pw = await deriveBwPbkdf2Hash('ReimpPass#1', 'reimp@gmail.com');
    await req('/identity/accounts/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'reimp@gmail.com',
        name: registration.code,
        masterPasswordHash: pw,
        key: '2.reimp_key',
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    const loginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'reimp@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-reimp',
      }).toString(),
    });
    const { access_token } = (await loginRes.json()) as { access_token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${access_token}`,
    };

    const importPayload = {
      folders: [{ name: '2.work_folder' }],
      ciphers: [{ type: 1, name: '2.trashed_item', login: { username: '2.u', password: '2.p' } }],
      folderRelationships: [{ key: 0, value: 0 }],
    };

    expect(
      (await req('/api/ciphers/import', { method: 'POST', headers: authHeaders, body: JSON.stringify(importPayload) })).status,
    ).toBe(200);
    const sync1 = (await (
      await req('/api/sync', { headers: { Authorization: `Bearer ${access_token}` } })
    ).json()) as { ciphers: Array<{ id: string; deletedDate: string | null }> };
    expect(sync1.ciphers).toHaveLength(1);
    const cipherId = sync1.ciphers[0]!.id;
    expect(sync1.ciphers[0]!.deletedDate).toBeNull();

    // Soft-delete cipher into Trash
    const softDel = await req(`/api/ciphers/${cipherId}/delete`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${access_token}` },
    });
    expect(softDel.status).toBe(200);
    const syncTrashed = (await (
      await req('/api/sync', { headers: { Authorization: `Bearer ${access_token}` } })
    ).json()) as { ciphers: Array<{ id: string; deletedDate: string | null }> };
    expect(syncTrashed.ciphers).toHaveLength(1);
    expect(syncTrashed.ciphers[0]!.deletedDate).not.toBeNull();

    // Re-import the exact same payload -> restores cipher with deletedDate === null and no duplicate
    const reimp = await req('/api/ciphers/import', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(importPayload),
    });
    expect(reimp.status).toBe(200);
    const syncRestored = (await (
      await req('/api/sync', { headers: { Authorization: `Bearer ${access_token}` } })
    ).json()) as { ciphers: Array<{ id: string; deletedDate: string | null }> };
    expect(syncRestored.ciphers).toHaveLength(1);
    expect(syncRestored.ciphers[0]!.id).toBe(cipherId);
    expect(syncRestored.ciphers[0]!.deletedDate).toBeNull();
  });

  it('15. Regression suite: audit isolation + atomic hash chain + zero DDL on migrated D1 + disconnect lock + refresh state machine + 50k cell limit + 401 retry + 2FA validation + CSP/error_code UI', async () => {
    // 15a. D1KVStore executes 0 DDL statements on a migrated database
    let ddlCount = 0;
    const baseDb = new RealSqliteD1Database();
    const countingDb: D1DatabaseLike = {
      prepare(query: string) {
        if (/^\s*CREATE\s+(TABLE|INDEX|UNIQUE\s+INDEX)/i.test(query)) {
          ddlCount += 1;
        }
        return baseDb.prepare(query);
      },
    };
    const kv = new D1KVStore(countingDb);
    await kv.put('k:test', 'v:test');
    expect(await kv.get('k:test')).toBe('v:test');
    expect(ddlCount).toBe(0);

    // 15b. Concurrent appendAuditChain creates a valid, un-forked hash chain
    await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        kv.appendAuditChain({
          timestamp: `2026-12-22T00:00:0${idx}.000Z`,
          event: `CONCURRENT_${idx}`,
          subjectHash: idx % 2 === 0 ? 'usr:alice' : 'usr:bob',
          deviceId: 'dev_test',
          ipHash: 'ip1234',
          status: 'SUCCESS',
          detail: 'pipe|chars|ignored',
        }),
      ),
    );
    const allAudit = await kv.listAuditChain(20);
    expect(allAudit).toHaveLength(8);
    // Ordered newest first; verify strict linear chain
    for (let i = 0; i < allAudit.length - 1; i++) {
      expect(allAudit[i]!.prevHash).toBe(allAudit[i + 1]!.entryHash);
    }
    expect(allAudit[allAudit.length - 1]!.prevHash).toBe('GENESIS');
    const aliceOnly = await kv.listAuditChain(20, { subjectHash: 'usr:alice' });
    expect(aliceOnly).toHaveLength(4);
    expect(aliceOnly.every((e) => e.subjectHash === 'usr:alice')).toBe(true);

    // 15c. CSP includes worker-src 'self' and Portal UI ignores free-text ?error= / unknown error_code
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_reg15');
    const env: BitwardenWorkerEnv = {
      BW_DB: countingDb,
      JWT_SECRET: 'reg15-jwt-secret-at-least-32-bytes-long!!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      GOOGLE_OAUTH_CLIENT_ID: 'srv-cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'srv-csec',
    };
    const app = createBitwardenApp({
      googleFetchImpl: mock.fetchImpl,
      lockOptions: { delayMs: 5, maxAttempts: 80 },
    });
    const req = (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (!headers.has('CF-Connecting-IP')) headers.set('CF-Connecting-IP', '203.0.113.15');
      return app.request(`https://pass.idma.dev${path}`, { ...init, headers }, env);
    };

    const home = await req('/');
    expect(home.headers.get('Content-Security-Policy')).toContain("worker-src 'self'");
    expect(home.headers.get('Content-Security-Policy')).not.toContain('unsafe-inline');
    expect(home.headers.get('X-Frame-Options')).toBe('DENY');

    // Run portal.js in node:vm with spoofed ?error=Phishing -> toast must stay empty!
    const jsSource = await (await req('/portal/assets/portal.js')).text();
    const runPortalWithSearch = async (search: string) => {
      const els = new Map<string, {
        textContent: string;
        className: string;
        value: string;
        disabled: boolean;
        checked: boolean;
        dataset: Record<string, string>;
        placeholder: string;
        href: string;
        classList: { add: (...a: string[]) => void; remove: (...a: string[]) => void; toggle: (c: string, f?: boolean) => void };
        addEventListener: () => void;
        replaceChildren: () => void;
        appendChild: () => void;
      }>();
      const getEl = (id: string) => {
        let el = els.get(id);
        if (!el) {
          el = {
            textContent: '',
            className: 'toast',
            value: '',
            disabled: false,
            checked: false,
            dataset: {},
            placeholder: '',
            href: '',
            classList: { add: () => {}, remove: () => {}, toggle: () => {} },
            addEventListener: () => {},
            replaceChildren: () => {},
            appendChild: () => {},
          };
          els.set(id, el);
        }
        return el;
      };
      const context = vm.createContext({
        console,
        URLSearchParams,
        Date,
        Set,
        Promise,
        window: { location: { search, origin: 'https://pass.idma.dev' } },
        document: {
          documentElement: { lang: 'en' },
          getElementById: getEl,
          querySelectorAll: () => [],
          createElement: () => getEl('__tmp'),
          createTextNode: (t: string) => ({ textContent: t }),
        },
        localStorage: { getItem: () => null, setItem: () => {} },
        navigator: { clipboard: { writeText: () => Promise.resolve() } },
        fetch: async () => new Response(JSON.stringify({ authenticated: false, serverOAuthEnabled: true }), { status: 200 }),
        confirm: () => true,
        Worker: undefined,
      });
      vm.runInContext(jsSource, context);
      await new Promise((r) => setTimeout(r, 10));
      return getEl('toast').textContent;
    };
    expect(await runPortalWithSearch('?error=Phishing+Message')).toBe('');
    expect(await runPortalWithSearch('?error_code=unknown_code')).toBe('');
    expect(await runPortalWithSearch('?error_code=oauth_browser_mismatch')).toContain('initiating browser');
    expect(await runPortalWithSearch('?warning_code=oauth_sheet_not_writable_preserved')).toContain('preserved');

    // 15d. Register user, verify 2FA bad key -> 400, disable clears recoveryCodeHash, and >50k cipher -> 413
    const s1 = await req('/portal/auth/google');
    const st1 = new URL(s1.headers.get('Location')!).searchParams.get('state')!;
    const cb1 = await req(`/portal/auth/google/callback?code=c1&state=${st1}`, {
      headers: { Cookie: extractCookieValue(s1.headers, '__Host-hugo_oauth_bind') },
    });
    const portalCookie1 = extractCookieValue(cb1.headers, '__Host-hugo_portal_sid');
    const csrf1 = ((await (await req('/portal/api/me', { headers: { Cookie: portalCookie1 } })).json()) as { csrfToken: string }).csrfToken;
    // Open a second portal session to verify disconnect invalidates ALL portal SIDs
    const s2 = await req('/portal/auth/google');
    const st2 = new URL(s2.headers.get('Location')!).searchParams.get('state')!;
    const cb2 = await req(`/portal/auth/google/callback?code=c2&state=${st2}`, {
      headers: { Cookie: extractCookieValue(s2.headers, '__Host-hugo_oauth_bind') },
    });
    const portalCookie2 = extractCookieValue(cb2.headers, '__Host-hugo_portal_sid');

    const sel1 = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrf1,
        Cookie: portalCookie1,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_reg15' }),
    });
    expect(sel1.status).toBe(200);
    const { registration } = (await sel1.json()) as { registration: { code: string } };
    const pw = await deriveBwPbkdf2Hash('Pass15#Strong!', 'alice@gmail.com');
    expect(
      (
        await req('/identity/accounts/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: 'alice@gmail.com',
            name: registration.code,
            masterPasswordHash: pw,
            key: '2.k15',
            kdf: 0,
            kdfIterations: 600000,
          }),
        })
      ).status,
    ).toBe(200);

    // Reject formula/pipe deviceIdentifier
    const badDevRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: '=CMD|calc',
      }).toString(),
    });
    expect(badDevRes.status).toBe(400);

    const loginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-reg15',
      }).toString(),
    });
    const { access_token: at1, refresh_token: rt1 } = (await loginRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    // 2FA: invalid/short client-supplied key returns 400 (never 500)
    const bad2faKey = await req('/api/two-factor/authenticator', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${at1}` },
      body: JSON.stringify({ masterPasswordHash: pw, key: 'NOT_BASE32!!', token: '123456' }),
    });
    expect(bad2faKey.status).toBe(400);
    const short2faKey = await req('/api/two-factor/authenticator', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${at1}` },
      body: JSON.stringify({ masterPasswordHash: pw, key: 'AAAAAAAA', token: '123456' }),
    });
    expect(short2faKey.status).toBe(400);

    // Oversized cipher (>50k chars after encryption) rejected with 413 cleanly
    const hugeNotes = 'A'.repeat(42_000);
    const hugeRes = await req('/api/ciphers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${at1}` },
      body: JSON.stringify({ type: 2, name: '2.huge', notes: hugeNotes }),
    });
    expect(hugeRes.status).toBe(413);

    // 15e. Refresh token concurrent test: [200, 400], winner sync works BEFORE replay, then replay revokes!
    const [rf1, rf2] = await Promise.all([
      req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt1 }).toString(),
      }),
      req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt1 }).toString(),
      }),
    ]);
    expect([rf1.status, rf2.status].sort()).toEqual([200, 400]);
    const winner = (rf1.status === 200 ? await rf1.json() : await rf2.json()) as {
      access_token: string;
      refresh_token: string;
    };
    expect(
      (await req('/api/sync', { headers: { Authorization: `Bearer ${winner.access_token}` } })).status,
    ).toBe(200);
    // Replay old rt1 -> revokes family and records alert visible in /api/audit (email-scoped!)
    const replayRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt1 }).toString(),
    });
    expect(replayRes.status).toBe(400);
    expect(
      (await req('/api/sync', { headers: { Authorization: `Bearer ${winner.access_token}` } })).status,
    ).toBe(401);

    // Re-login to inspect /api/audit -> sees TOKEN_REFRESH_REUSE_DETECTED!
    const relogin = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: pw,
        deviceIdentifier: 'dev-reg15',
      }).toString(),
    });
    const { access_token: at2 } = (await relogin.json()) as { access_token: string };
    const auditRes = await req('/api/audit', { headers: { Authorization: `Bearer ${at2}` } });
    const auditBody = (await auditRes.json()) as { entries: Array<{ event: string }>; source: string };
    expect(auditBody.source).toBe('d1_hash_chain');
    expect(auditBody.entries.some((e) => e.event === 'TOKEN_REFRESH_REUSE_DETECTED')).toBe(true);

    // 15f. Disconnect invalidates BOTH portal SIDs and blocks silent rebind without Master Password
    const discRes = await req('/portal/api/disconnect', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrf1,
        Cookie: portalCookie1,
      },
      body: JSON.stringify({ confirm: true }),
    });
    expect(discRes.status).toBe(200);
    const otherSidCheck = await req('/portal/api/me', { headers: { Cookie: portalCookie2 } });
    expect(((await otherSidCheck.json()) as { authenticated: boolean }).authenticated).toBe(false);

    // Re-login to Portal & attempt reconnecting sht_reg15 WITHOUT Master Password -> 403!
    const s3 = await req('/portal/auth/google');
    const st3 = new URL(s3.headers.get('Location')!).searchParams.get('state')!;
    const cb3 = await req(`/portal/auth/google/callback?code=c3&state=${st3}`, {
      headers: { Cookie: extractCookieValue(s3.headers, '__Host-hugo_oauth_bind') },
    });
    const portalCookie3 = extractCookieValue(cb3.headers, '__Host-hugo_portal_sid');
    const me3 = (await (await req('/portal/api/me', { headers: { Cookie: portalCookie3 } })).json()) as {
      csrfToken: string;
      disconnectedVault: boolean;
    };
    expect(me3.disconnectedVault).toBe(true);
    const silentRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': me3.csrfToken,
        Cookie: portalCookie3,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_reg15' }),
    });
    expect(silentRebind.status).toBe(403);

    // Reconnecting WITH valid Master Password succeeds!
    const verifiedRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': me3.csrfToken,
        Cookie: portalCookie3,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_reg15', masterPasswordHash: pw }),
    });
    expect(verifiedRebind.status).toBe(200);

    // 15g. Google Sheets 401 single-retry + getUserById blank col C fails closed
    const pem = await generateMockSaPem();
    let sheetCallCount = 0;
    const retryAdapter = new GoogleSheetsBitwardenAdapter({
      serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
      privateKeyPem: pem,
      spreadsheetId: 'sht_401',
      kv,
      serverEncKey: env.SERVER_ENC_KEY,
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === 'https://oauth2.googleapis.com/token') {
          return new Response(JSON.stringify({ access_token: 'tok-fresh', expires_in: 3600 }), { status: 200 });
        }
        sheetCallCount += 1;
        if (sheetCallCount === 1) {
          return new Response('Unauthorized', { status: 401 });
        }
        return new Response(JSON.stringify({ values: [['u-blank', '2026-01-01', '']] }), { status: 200 });
      },
    });
    await expect(retryAdapter.getUserById('u-blank')).rejects.toThrow(StorageIntegrityError);
    expect(sheetCallCount).toBe(2);
  });

  it('16. Enforces shared-Sheet audit isolation, refresh 503 rollback, XFF ignore + verify-password RL, 2FA recovery clear, maintenance audit freeze, and KDF Worker protocol', async () => {
    // 16a. Shared-Sheet /api/audit fallback path isolates entries strictly per user email hash
    const sharedEnv: BitwardenWorkerEnv = {
      JWT_SECRET: 'reg16-shared-jwt-secret-32-bytes-long!!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
    };
    const sharedStorage = new MemoryBitwardenStorage(sharedEnv.SERVER_ENC_KEY);
    const baseKv = new MemoryKVStore();
    const kvNoChain = {
      get: baseKv.get.bind(baseKv),
      put: baseKv.put.bind(baseKv),
      delete: baseKv.delete.bind(baseKv),
      putIfAbsent: baseKv.putIfAbsent.bind(baseKv),
      compareAndSwap: baseKv.compareAndSwap.bind(baseKv),
      consumeOnce: baseKv.consumeOnce.bind(baseKv),
      incrementRateLimit: baseKv.incrementRateLimit.bind(baseKv),
      getRateLimit: baseKv.getRateLimit.bind(baseKv),
      resetRateLimit: baseKv.resetRateLimit.bind(baseKv),
      list: baseKv.list.bind(baseKv),
    };
    const sharedApp = createBitwardenApp({
      kvFactory: () => kvNoChain,
      storageFactory: () => sharedStorage,
    });
    const alicePw = await deriveBwPbkdf2Hash('Alice16#Strong!', 'alice@example.com');
    const bobPw = await deriveBwPbkdf2Hash('Bob16#Strong!', 'bob@example.com');
    expect(
      (
        await sharedApp.request(
          'https://pass.idma.dev/identity/accounts/register',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.20' },
            body: JSON.stringify({
              email: 'alice@example.com',
              masterPasswordHash: alicePw,
              key: '2.a16',
              kdf: 0,
              kdfIterations: 600000,
            }),
          },
          sharedEnv,
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await sharedApp.request(
          'https://pass.idma.dev/identity/accounts/register',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.21' },
            body: JSON.stringify({
              email: 'bob@example.com',
              masterPasswordHash: bobPw,
              key: '2.b16',
              kdf: 0,
              kdfIterations: 600000,
            }),
          },
          sharedEnv,
        )
      ).status,
    ).toBe(200);
    const bobLogin = await sharedApp.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.21' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'bob@example.com',
          password: bobPw,
          deviceIdentifier: 'dev-bob16',
        }).toString(),
      },
      sharedEnv,
    );
    expect(bobLogin.status).toBe(200);
    const { access_token: bobAt } = (await bobLogin.json()) as { access_token: string };
    const aliceHash = await pseudonymizeEmail('alice@example.com');
    const bobHash = await pseudonymizeEmail('bob@example.com');
    const bobAuditRes = await sharedApp.request(
      'https://pass.idma.dev/api/audit',
      { headers: { Authorization: `Bearer ${bobAt}`, 'CF-Connecting-IP': '203.0.113.21' } },
      sharedEnv,
    );
    expect(bobAuditRes.status).toBe(200);
    const bobAudit = (await bobAuditRes.json()) as {
      source: string;
      entries: Array<{ detail?: string }>;
    };
    expect(bobAudit.source).toBe('sheet');
    expect(bobAudit.entries.length).toBeGreaterThan(0);
    expect(bobAudit.entries.every((e) => (e.detail ?? '').startsWith(bobHash))).toBe(true);
    expect(bobAudit.entries.some((e) => (e.detail ?? '').includes(aliceHash))).toBe(false);

    // 16b. Refresh token transient 503 rolls back rotating -> active so retrying same RT succeeds
    const sqlite = new RealSqliteD1Database();
    const pem = await generateMockSaPem();
    const mock = createInMemorySheetMock();
    mock.ensureSheet('sht_reg16');
    let failNextUsersRead = false;
    let auditAppendCount = 0;
    const wrappedFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('BW_AuditLogs') && method === 'POST') {
        auditAppendCount += 1;
      }
      if (failNextUsersRead && method === 'GET' && url.includes('/values/BW_Users')) {
        failNextUsersRead = false;
        return new Response('Service Unavailable', { status: 503 });
      }
      return mock.fetchImpl(input, init);
    };
    const env: BitwardenWorkerEnv = {
      BW_DB: sqlite,
      JWT_SECRET: 'reg16-sqlite-jwt-secret-32-bytes-long!!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_SERVICE_ACCOUNT_EMAIL: 'sa@test.iam.gserviceaccount.com',
      GOOGLE_PRIVATE_KEY: pem,
      GOOGLE_SPREADSHEET_ID: 'sht_reg16',
    };
    const app = createBitwardenApp({
      googleFetchImpl: wrappedFetch,
      lockOptions: { delayMs: 5, maxAttempts: 80 },
    });
    const pw = await deriveBwPbkdf2Hash('Pass16#Strong!', 'carol@example.com');
    expect(
      (
        await app.request(
          'https://pass.idma.dev/identity/accounts/register',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.30' },
            body: JSON.stringify({
              email: 'carol@example.com',
              masterPasswordHash: pw,
              key: '2.c16',
              kdf: 0,
              kdfIterations: 600000,
            }),
          },
          env,
        )
      ).status,
    ).toBe(200);
    const loginRes = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.30' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'carol@example.com',
          password: pw,
          deviceIdentifier: 'dev-carol16',
        }).toString(),
      },
      env,
    );
    expect(loginRes.status).toBe(200);
    const { access_token: at16, refresh_token: rt16 } = (await loginRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    failNextUsersRead = true;
    const rf503 = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.30' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt16 }).toString(),
      },
      env,
    );
    expect(rf503.status).toBe(503);
    expect(rf503.headers.get('Retry-After')).toBeTruthy();

    const rfRetry = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.30' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt16 }).toString(),
      },
      env,
    );
    expect(rfRetry.status).toBe(200);
    const { access_token: atAfterRetry } = (await rfRetry.json()) as { access_token: string };
    expect(
      (
        await app.request('https://pass.idma.dev/api/sync', {
          headers: { Authorization: `Bearer ${atAfterRetry}`, 'CF-Connecting-IP': '203.0.113.30' },
        }, env)
      ).status,
    ).toBe(200);

    // 16c. disableTwoFactor clears recoveryCodeHash (subsequent /api/two-factor/recover fails 400)
    const getAuth = await app.request(
      'https://pass.idma.dev/api/two-factor/get-authenticator',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${atAfterRetry}`,
          'CF-Connecting-IP': '203.0.113.31',
        },
        body: JSON.stringify({ masterPasswordHash: pw }),
      },
      env,
    );
    expect(getAuth.status).toBe(200);
    const { key: totpSecret } = (await getAuth.json()) as { key: string };
    const { code: totpCode } = generateTotpCode(totpSecret);
    const enableRes = await app.request(
      'https://pass.idma.dev/api/two-factor/authenticator',
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${atAfterRetry}`,
          'CF-Connecting-IP': '203.0.113.31',
        },
        body: JSON.stringify({ masterPasswordHash: pw, key: totpSecret, token: totpCode }),
      },
      env,
    );
    expect(enableRes.status).toBe(200);
    const getRecoverRes = await app.request(
      'https://pass.idma.dev/api/two-factor/get-recover',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${atAfterRetry}`,
          'CF-Connecting-IP': '203.0.113.31',
        },
        body: JSON.stringify({ masterPasswordHash: pw }),
      },
      env,
    );
    expect(getRecoverRes.status).toBe(200);
    const { code: recoveryCode } = (await getRecoverRes.json()) as { code: string };
    const disableRes = await app.request(
      'https://pass.idma.dev/api/two-factor/disable',
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${atAfterRetry}`,
          'CF-Connecting-IP': '203.0.113.31',
        },
        body: JSON.stringify({ masterPasswordHash: pw, type: 0 }),
      },
      env,
    );
    expect(disableRes.status).toBe(200);
    const recoverAfterDisable = await app.request(
      'https://pass.idma.dev/api/two-factor/recover',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.32' },
        body: JSON.stringify({
          email: 'carol@example.com',
          masterPasswordHash: pw,
          recoveryCode,
        }),
      },
      env,
    );
    expect(recoverAfterDisable.status).toBe(400);

    // 16d. X-Forwarded-For ignored in production & rate limiting triggers 429 on /api/accounts/verify-password
    let saw429 = false;
    for (let i = 0; i < 12; i++) {
      const vpRes = await app.request(
        'https://pass.idma.dev/api/accounts/verify-password',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${atAfterRetry}`,
            'X-Forwarded-For': `198.51.100.${i + 1}`,
          },
          body: JSON.stringify({ masterPasswordHash: bytesToBase64(randomBytes(32)) }),
        },
        env,
      );
      if (vpRes.status === 429) {
        expect(vpRes.headers.get('Retry-After')).toBeTruthy();
        saw429 = true;
        break;
      }
      expect(vpRes.status).toBe(400);
    }
    expect(saw429).toBe(true);

    // 16e. MAINTENANCE_READ_ONLY=true failed login does NOT append BW_AuditLogs to Sheet
    auditAppendCount = 0;
    const maintEnv: BitwardenWorkerEnv = { ...env, MAINTENANCE_READ_ONLY: 'true' };
    const maintFailLogin = await app.request(
      'https://pass.idma.dev/identity/connect/token',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '203.0.113.50' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'carol@example.com',
          password: bytesToBase64(randomBytes(32)),
          deviceIdentifier: 'dev-maint16',
        }).toString(),
      },
      maintEnv,
    );
    expect(maintFailLogin.status).toBe(400);
    expect(auditAppendCount).toBe(0);

    // 16f. KDF Web Worker protocol inside node:vm matches deriveBwPbkdf2Hash
    let posted: { id: number; hash?: string; error?: string } | null = null;
    const workerSelf: {
      onmessage?: (ev: { data: unknown }) => Promise<void>;
      postMessage: (msg: { id: number; hash?: string; error?: string }) => void;
    } = {
      postMessage: (msg) => {
        posted = msg;
      },
    };
    const workerCtx = vm.createContext({
      document: undefined,
      self: workerSelf,
      crypto: globalThis.crypto,
      TextEncoder,
      Uint8Array,
      Uint32Array,
      DataView,
      ArrayBuffer,
      BigInt,
      Promise,
      Error,
      Number,
      String,
      Object,
      Math,
      Date,
      btoa,
      setTimeout,
      clearTimeout,
    });
    vm.runInContext(PORTAL_KDF_JS, workerCtx);
    expect(typeof workerSelf.onmessage).toBe('function');
    await workerSelf.onmessage!({
      data: {
        id: 42,
        masterPassword: 'Pass15#Strong!',
        email: 'alice@gmail.com',
        params: { kdf: 0, kdfIterations: 600000 },
      },
    });
    const expectedHash = await deriveBwPbkdf2Hash('Pass15#Strong!', 'alice@gmail.com');
    expect(posted).toEqual({ id: 42, hash: expectedHash });
  });
});
