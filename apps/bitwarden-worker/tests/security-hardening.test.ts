import { describe, expect, it } from 'vitest';
import {
  base64ToBytes,
  bytesToBase64,
  encryptAesGcm,
  generateTotpCode,
  randomBytes,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
import {
  GoogleSheetsBitwardenAdapter,
  MemoryBitwardenStorage,
  MemoryKVStore,
  StorageIntegrityError,
  createBitwardenApp,
  migrateLegacySheetEncryption,
} from '../src/index.js';
import { PORTAL_JS } from '../src/portal/assets.js';
import { encryptAtRest, parseServerKeyring } from '../src/security/crypto.js';
import type { BitwardenWorkerEnv, BwCipherRecord, BwFolderRecord, BwUserRecord } from '../src/types.js';

function makeValidUser(overrides: Partial<BwUserRecord> = {}): BwUserRecord {
  const now = new Date().toISOString();
  return {
    id: 'user-1',
    email: 'alice@example.com',
    name: 'Alice',
    masterPasswordSalt: 'salt_1234567890',
    masterPasswordHash: 'hash_1234567890123456',
    masterPasswordHint: null,
    key: '2.mock_key',
    keyId: null,
    publicKey: null,
    privateKey: null,
    signedPublicKey: null,
    signatureKeyPair: null,
    securityState: null,
    kdf: 0,
    kdfIterations: 600000,
    kdfMemory: null,
    kdfParallelism: null,
    securityStamp: 'stamp-1',
    authGeneration: 1,
    revisionDate: Date.now(),
    twoFactorEnabled: false,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeValidCipher(overrides: Partial<BwCipherRecord> = {}): BwCipherRecord {
  const now = new Date().toISOString();
  return {
    id: 'cipher-1',
    userId: 'user-1',
    type: 1,
    folderId: null,
    organizationId: null,
    name: '2.enc_name',
    notes: null,
    key: null,
    fields: null,
    login: { password: '2.enc_password' },
    secureNote: null,
    card: null,
    identity: null,
    sshKey: null,
    favorite: false,
    reprompt: 0,
    passwordHistory: null,
    creationDate: now,
    revisionDate: now,
    deletedDate: null,
    ...overrides,
  };
}

function makeValidFolder(overrides: Partial<BwFolderRecord> = {}): BwFolderRecord {
  return {
    id: 'folder-1',
    userId: 'user-1',
    name: '2.folder',
    revisionDate: new Date().toISOString(),
    ...overrides,
  };
}

function extractCookieValue(headers: Headers, name: string): string {
  const list =
    typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : (headers.get('Set-Cookie') ?? '').split(/,(?=\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/);
  for (const header of list) {
    const match = header.match(
      new RegExp(`(?:^|\\s)${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}=([^;]+)`),
    );
    if (match?.[1]) {
      return `${name}=${match[1]}`;
    }
  }
  return '';
}

function createBitwardenHarness(overrides: Partial<BitwardenWorkerEnv> = {}) {
  const kv = new MemoryKVStore();
  const serverEncKey = bytesToBase64(randomBytes(32));
  const storage = new MemoryBitwardenStorage(serverEncKey);
  const env: BitwardenWorkerEnv = {
    BW_KV: kv,
    JWT_SECRET: 'bw-security-hardening-jwt-secret-32-bytes!',
    SERVER_ENC_KEY: serverEncKey,
    ENCRYPT_SHEET_AT_REST: 'true',
    ...overrides,
  };
  const app = createBitwardenApp({
    storageFactory: () => storage,
    kvFactory: () => kv,
  });

  const req = (path: string, init: RequestInit & { ip?: string } = {}) => {
    const headers = new Headers(init.headers);
    if (!headers.has('CF-Connecting-IP')) {
      headers.set('CF-Connecting-IP', init.ip ?? '203.0.113.10');
    }
    return app.request(`https://vault.hugo.test${path}`, { ...init, headers }, env);
  };

  return { app, kv, storage, env, req };
}

async function registerAndLogin(
  req: (path: string, init?: RequestInit & { ip?: string }) => Promise<Response>,
  email: string,
  deviceIdentifier = 'dev-1',
) {
  const verifyRes = await req('/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email }),
  });
  expect(verifyRes.status).toBe(200);
  const verifyToken = (await verifyRes.json()) as string;
  const pwHash = bytesToBase64(randomBytes(32));
  const regRes = await req('/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'Test User',
      masterPasswordHash: pwHash,
      userSymmetricKey: '2.sym_key',
      emailVerificationToken: verifyToken,
      kdf: 0,
      kdfIterations: 600000,
    }),
  });
  expect(regRes.status).toBe(200);

  const tokRes = await req('/identity/connect/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      username: email,
      password: pwHash,
      deviceIdentifier,
      deviceName: 'Test Browser',
    }).toString(),
  });
  expect(tokRes.status).toBe(200);
  const tokens = (await tokRes.json()) as {
    access_token: string;
    refresh_token: string;
  };
  return { email, pwHash, ...tokens };
}

function createSheetMockFetch(tabs: Record<string, string[][]>): typeof fetch {
  return async (input) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url === 'https://oauth2.googleapis.com/token') {
      return new Response(
        JSON.stringify({ access_token: 'mock-sa-token', expires_in: 3600 }),
        { status: 200 },
      );
    }
    if (url.includes('fields=sheets.properties')) {
      return new Response(
        JSON.stringify({
          sheets: [
            { properties: { sheetId: 1, title: 'BW_Users' } },
            { properties: { sheetId: 2, title: 'BW_Ciphers' } },
            { properties: { sheetId: 3, title: 'BW_Folders' } },
            { properties: { sheetId: 4, title: 'BW_AuditLogs' } },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes('/values/')) {
      const m = decodeURIComponent(url).match(/\/values\/([^!?]+)/);
      const tab = m?.[1] ?? '';
      return new Response(JSON.stringify({ values: tabs[tab] ?? [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };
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
  return `-----BEGIN PRIVATE KEY-----\n${bytesToBase64(pkcs8)}\n-----END PRIVATE KEY-----`;
}

describe('Bitwarden Worker Security Hardening Regression Suite', () => {
  it('1-5. Rejects plaintext, malformed envelopes, AAD/row-ID swaps, and duplicate IDs in Memory & GoogleSheets adapters', async () => {
    const key = bytesToBase64(randomBytes(32));
    const mem = new MemoryBitwardenStorage(key);
    const user = makeValidUser();
    const cipher = makeValidCipher();
    const folder = makeValidFolder();

    // 1 & 2. Plaintext user, cipher, and folder rejected when encryption enabled
    mem.rawUsers.set(user.id, JSON.stringify(user));
    await expect(mem.getUserById(user.id)).rejects.toThrow(StorageIntegrityError);
    await expect(mem.getUserByEmail(user.email)).rejects.toThrow(StorageIntegrityError);
    mem.rawUsers.clear();

    mem.rawCiphers.set(cipher.id, JSON.stringify(cipher));
    await expect(mem.listCiphers(user.id)).rejects.toThrow(StorageIntegrityError);
    mem.rawCiphers.clear();

    mem.rawFolders.set(folder.id, JSON.stringify(folder));
    await expect(mem.listFolders(user.id)).rejects.toThrow(StorageIntegrityError);
    mem.rawFolders.clear();

    // 3. Malformed envelopes rejected (wrong version, bad base64, short IV, tampered tag)
    mem.rawCiphers.set(cipher.id, 'v9.gcm.k1.AAAA.BBBB');
    await expect(mem.listCiphers(user.id)).rejects.toThrow(StorageIntegrityError);
    mem.rawCiphers.set(cipher.id, 'v2.gcm.k1.not_valid_iv.BBBB');
    await expect(mem.listCiphers(user.id)).rejects.toThrow(StorageIntegrityError);

    const encValid = await encryptAtRest(
      key,
      JSON.stringify(cipher),
      `hugo-bw:sheet:cipher:v1:${cipher.id}`,
      'sheet',
    );
    const flipIdx = encValid.length - 3;
    const tamperedTag =
      encValid.slice(0, flipIdx) +
      (encValid[flipIdx] === 'A' ? 'B' : 'A') +
      encValid.slice(flipIdx + 1);
    mem.rawCiphers.set(cipher.id, tamperedTag);
    await expect(mem.listCiphers(user.id)).rejects.toThrow(StorageIntegrityError);

    // 4. Cross-row ciphertext swap / ID mismatch rejected
    const cipher2 = makeValidCipher({ id: 'cipher-2' });
    const encC2 = await encryptAtRest(
      key,
      JSON.stringify(cipher2),
      `hugo-bw:sheet:cipher:v1:${cipher2.id}`,
      'sheet',
    );
    mem.rawCiphers.clear();
    mem.rawCiphers.set(cipher.id, encC2); // AAD is for cipher-2, stored under cipher-1
    await expect(mem.listCiphers(user.id)).rejects.toThrow(StorageIntegrityError);

    const wrongInnerId = await encryptAtRest(
      key,
      JSON.stringify({ ...cipher2, id: 'cipher-2' }),
      `hugo-bw:sheet:cipher:v1:${cipher.id}`,
      'sheet',
    );
    mem.rawCiphers.set(cipher.id, wrongInnerId); // AAD matches row ID, inner JSON ID mismatches!
    await expect(mem.listCiphers(user.id)).rejects.toThrow(StorageIntegrityError);

    // GoogleSheetsBitwardenAdapter: plaintext, duplicate row ID, and key rotation compat
    const pem = await generateMockSaPem();
    const encUser = await encryptAtRest(
      key,
      JSON.stringify(user),
      `hugo-bw:sheet:user:v1:${user.id}`,
      'sheet',
    );
    const encFolder = await encryptAtRest(
      key,
      JSON.stringify(folder),
      `hugo-bw:sheet:folder:v1:${folder.id}`,
      'sheet',
    );

    // 5. Duplicate record ID detected in GoogleSheetsBitwardenAdapter
    const dupAdapter = new GoogleSheetsBitwardenAdapter({
      serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
      privateKeyPem: pem,
      spreadsheetId: 'sheet-dup',
      kv: new MemoryKVStore(),
      serverEncKey: key,
      fetchImpl: createSheetMockFetch({
        BW_Users: [
          [user.id, user.updatedAt, encUser],
          [user.id, user.updatedAt, encUser],
        ],
        BW_Folders: [
          [folder.id, folder.revisionDate, encFolder],
          [folder.id, folder.revisionDate, encFolder],
        ],
        BW_Ciphers: [
          [cipher.id, cipher.revisionDate, '', JSON.stringify(cipher)], // plaintext!
        ],
      }),
    });
    await expect(dupAdapter.getUserByEmail(user.email)).rejects.toThrow(/Duplicate user ID/);
    await expect(dupAdapter.listFolders(user.id)).rejects.toThrow(/Duplicate folder ID/);
    await expect(dupAdapter.listCiphers(user.id)).rejects.toThrow(/Plaintext record rejected/);

    // Missing serverEncKey without allowPlaintextDev fails closed
    expect(
      () =>
        new GoogleSheetsBitwardenAdapter({
          serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
          privateKeyPem: pem,
          spreadsheetId: 'sheet-no-key',
          kv: new MemoryKVStore(),
        }),
    ).toThrow(StorageIntegrityError);
  });

  it('6-10. Invalidates old refresh tokens on password/KDF/recovery, clears remembered 2FA, detects reuse, and handles concurrent refresh atomically', async () => {
    const { req, kv } = createBitwardenHarness();
    const acct = await registerAndLogin(req, 'alice@example.com', 'dev-a');

    // 10. Concurrent refresh with same token -> at most ONE succeeds!
    const [r1, r2] = await Promise.all([
      req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: acct.refresh_token,
        }).toString(),
      }),
      req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: acct.refresh_token,
        }).toString(),
      }),
    ]);
    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toEqual([200, 400]);
    const winner = (r1.status === 200 ? await r1.json() : await r2.json()) as {
      access_token: string;
      refresh_token: string;
    };

    const preReplaySync = await req('/api/sync', {
      headers: { Authorization: `Bearer ${winner.access_token}` },
    });
    expect(preReplaySync.status).toBe(200);

    // 9. Refresh token reuse revokes the token family & active access/refresh tokens!
    const reuseRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: acct.refresh_token,
      }).toString(),
    });
    expect(reuseRes.status).toBe(400);

    // Newly rotated refresh token and access token are now revoked too!
    const postReuseRefresh = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: winner.refresh_token,
      }).toString(),
    });
    expect(postReuseRefresh.status).toBe(400);
    const postReuseSync = await req('/api/sync', {
      headers: { Authorization: `Bearer ${winner.access_token}` },
    });
    expect(postReuseSync.status).toBe(401);

    // Fresh login on same deviceIdentifier cleans up old refresh index (no orphan bw:rt:*)
    const login2 = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@example.com',
        password: acct.pwHash,
        deviceIdentifier: 'dev-a',
      }).toString(),
    });
    expect(login2.status).toBe(200);
    const tok2 = (await login2.json()) as { access_token: string; refresh_token: string };
    const rtKeysBefore = await kv.list({ prefix: 'bw:rt:' });
    expect(rtKeysBefore.keys).toHaveLength(1);

    // 6. Password change invalidates old refresh token
    const pw3 = bytesToBase64(randomBytes(32));
    const pwChange = await req('/api/accounts/password', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tok2.access_token}`,
      },
      body: JSON.stringify({
        masterPasswordHash: acct.pwHash,
        newMasterPasswordHash: pw3,
        key: '2.new_key',
      }),
    });
    expect(pwChange.status).toBe(200);
    expect((await kv.list({ prefix: 'bw:rt:' })).keys).toHaveLength(0);

    const refreshAfterPw = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tok2.refresh_token,
      }).toString(),
    });
    expect(refreshAfterPw.status).toBe(400);

    // 7. KDF change invalidates old refresh token
    const login3 = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@example.com',
        password: pw3,
        deviceIdentifier: 'dev-a',
      }).toString(),
    });
    const tok3 = (await login3.json()) as { access_token: string; refresh_token: string };
    const pw4 = bytesToBase64(randomBytes(32));
    const kdfRes = await req('/api/accounts/kdf', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tok3.access_token}`,
      },
      body: JSON.stringify({
        masterPasswordHash: pw3,
        newMasterPasswordHash: pw4,
        key: '2.argon_key',
        kdf: 1,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      }),
    });
    expect(kdfRes.status).toBe(200);
    const refreshAfterKdf = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tok3.refresh_token,
      }).toString(),
    });
    expect(refreshAfterKdf.status).toBe(400);

    // 8. 2FA recovery invalidates old refresh token & clears remembered 2FA tokens
    const login4 = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@example.com',
        password: pw4,
        deviceIdentifier: 'dev-2fa',
      }).toString(),
    });
    const tok4 = (await login4.json()) as { access_token: string };
    const getAuth = await req('/api/two-factor/get-authenticator', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tok4.access_token}`,
      },
      body: JSON.stringify({ masterPasswordHash: pw4 }),
    });
    const { key: totpSecret } = (await getAuth.json()) as { key: string };

    const t0 = Date.now();
    const realNow = Date.now;
    Date.now = () => t0;
    try {
      const enable2fa = await req('/api/two-factor/authenticator', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tok4.access_token}`,
        },
        body: JSON.stringify({
          masterPasswordHash: pw4,
          token: generateTotpCode(totpSecret, { timestampMs: t0 }).code,
        }),
      });
      const { recoveryCode } = (await enable2fa.json()) as { recoveryCode: string };

      const t1 = t0 + 35_000;
      Date.now = () => t1;
      const login2fa = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'alice@example.com',
          password: pw4,
          deviceIdentifier: 'dev-rem',
          twoFactorProvider: '0',
          twoFactorToken: generateTotpCode(totpSecret, { timestampMs: t1 }).code,
          twoFactorRemember: '1',
        }).toString(),
      });
      expect(login2fa.status).toBe(200);
      const tokRem = (await login2fa.json()) as {
        refresh_token: string;
        TwoFactorToken: string;
      };
      expect((await kv.list({ prefix: 'bw:2fa:remember:' })).keys).toHaveLength(1);

      const recRes = await req('/api/two-factor/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice@example.com',
          masterPasswordHash: pw4,
          recoveryCode,
        }),
      });
      expect(recRes.status).toBe(200);
      expect((await kv.list({ prefix: 'bw:2fa:remember:' })).keys).toHaveLength(0);

      const refreshAfterRecover = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: tokRem.refresh_token,
        }).toString(),
      });
      expect(refreshAfterRecover.status).toBe(400);
    } finally {
      Date.now = realNow;
    }
  });

  it('11-12. Enforces atomic TOTP anti-replay and registration code single-use under concurrent races', async () => {
    // 11. Concurrent TOTP replay
    {
      const { req } = createBitwardenHarness();
      const acct = await registerAndLogin(req, 'totp-race@example.com');
      const getAuth = await req('/api/two-factor/get-authenticator', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${acct.access_token}`,
        },
        body: JSON.stringify({ masterPasswordHash: acct.pwHash }),
      });
      const { key: secret } = (await getAuth.json()) as { key: string };
      const t0 = Date.now();
      const realNow = Date.now;
      Date.now = () => t0;
      try {
        await req('/api/two-factor/authenticator', {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${acct.access_token}`,
          },
          body: JSON.stringify({
            masterPasswordHash: acct.pwHash,
            token: generateTotpCode(secret, { timestampMs: t0 }).code,
          }),
        });

        const t1 = t0 + 35_000;
        Date.now = () => t1;
        const totp = generateTotpCode(secret, { timestampMs: t1 }).code;
        const [a, b] = await Promise.all([
          req('/identity/connect/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
              grant_type: 'password',
              username: 'totp-race@example.com',
              password: acct.pwHash,
              deviceIdentifier: 'd1',
              twoFactorProvider: '0',
              twoFactorToken: totp,
            }).toString(),
          }),
          req('/identity/connect/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
              grant_type: 'password',
              username: 'totp-race@example.com',
              password: acct.pwHash,
              deviceIdentifier: 'd2',
              twoFactorProvider: '0',
              twoFactorToken: totp,
            }).toString(),
          }),
        ]);
        expect([a.status, b.status].sort()).toEqual([200, 400]);
      } finally {
        Date.now = realNow;
      }
    }

    // 12. Concurrent registration code use -> only one succeeds
    {
      const kv = new MemoryKVStore();
      const serverEncKey = bytesToBase64(randomBytes(32));
      const storage = new MemoryBitwardenStorage(serverEncKey);
      const env: BitwardenWorkerEnv = {
        BW_KV: kv,
        JWT_SECRET: 'reg-race-jwt-secret-at-least-32-bytes-long!',
        SERVER_ENC_KEY: serverEncKey,
        ENCRYPT_SHEET_AT_REST: 'true',
      };
      const app = createBitwardenApp({
        storageFactory: () => storage,
        kvFactory: () => kv,
      });
      // Seed binding + registration code via portal helper
      const { issueRegistrationCode, saveUserStorageBinding } = await import(
        '../src/portal/routes.js'
      );
      await saveUserStorageBinding(kv, {
        email: 'race@gmail.com',
        provider: 'google-oauth',
        spreadsheetId: 'sheet-race',
        spreadsheetName: 'RaceSheet',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
      const { code } = await issueRegistrationCode(kv, serverEncKey, 'race@gmail.com', 'ip1');

      const vRes = await app.request(
        'https://vault.hugo.test/identity/accounts/register/send-verification-email',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.1' },
          body: JSON.stringify({ email: 'race@gmail.com' }),
        },
        env,
      );
      const verifyToken = (await vRes.json()) as string;
      const bodyPayload = JSON.stringify({
        email: 'race@gmail.com',
        masterPasswordHash: bytesToBase64(randomBytes(32)),
        userSymmetricKey: '2.key',
        masterPasswordHint: code,
        emailVerificationToken: verifyToken,
        kdf: 0,
        kdfIterations: 600000,
      });
      const [reg1, reg2] = await Promise.all([
        app.request(
          'https://vault.hugo.test/identity/accounts/register/finish',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.2' },
            body: bodyPayload,
          },
          env,
        ),
        app.request(
          'https://vault.hugo.test/identity/accounts/register/finish',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.3' },
            body: bodyPayload,
          },
          env,
        ),
      ]);
      expect([reg1.status, reg2.status].sort()).toEqual([200, 400]);
    }
  });

  it('13-17. Enforces OAuth browser binding, state single-use, email_verified=true, strict CORS, and Portal CSRF', async () => {
    let emailVerifiedMock = true;
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(
          JSON.stringify({ access_token: 'at_alice', refresh_token: 'rt_alice', expires_in: 3600 }),
          { status: 200 },
        );
      }
      if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'sub-alice-1', email: 'alice@gmail.com', email_verified: emailVerifiedMock }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 200 });
    };

    const kv = new MemoryKVStore();
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'oauth-csrf-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      GOOGLE_OAUTH_CLIENT_ID: 'srv-client-id',
      GOOGLE_OAUTH_CLIENT_SECRET: 'srv-client-secret',
    };
    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: mockFetch,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, init, env);

    // 13. OAuth callback with missing or wrong browser binding cookie is rejected WITHOUT deleting valid state
    const start = await req('/portal/auth/google');
    const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
    const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');

    const missingCookieCb = await req(`/portal/auth/google/callback?code=c1&state=${state}`);
    expect(missingCookieCb.headers.get('Location')).toBe('/?error_code=oauth_browser_binding_missing');

    const wrongCookieCb = await req(`/portal/auth/google/callback?code=c1&state=${state}`, {
      headers: { Cookie: '__Host-hugo_oauth_bind=attacker-secret' },
    });
    expect(wrongCookieCb.headers.get('Location')).toBe('/?error_code=oauth_browser_mismatch');

    // Valid browser still succeeds after attacker probe!
    const validCb = await req(`/portal/auth/google/callback?code=c1&state=${state}`, {
      headers: { Cookie: bindCookie },
    });
    expect(validCb.headers.get('Location')).toBe('/');
    const portalCookie = extractCookieValue(validCb.headers, '__Host-hugo_portal_sid');
    expect(portalCookie).toBeTruthy();

    // 14. Reusing OAuth state is rejected
    const replayCb = await req(`/portal/auth/google/callback?code=c1&state=${state}`, {
      headers: { Cookie: bindCookie },
    });
    expect(replayCb.headers.get('Location')).toBe('/?error_code=oauth_state_invalid');

    // 15. email_verified=false is rejected
    emailVerifiedMock = false;
    const start2 = await req('/portal/auth/google');
    const state2 = new URL(start2.headers.get('Location')!).searchParams.get('state')!;
    const bind2 = extractCookieValue(start2.headers, '__Host-hugo_oauth_bind');
    const unverifiedCb = await req(`/portal/auth/google/callback?code=c1&state=${state2}`, {
      headers: { Cookie: bind2 },
    });
    expect(unverifiedCb.headers.get('Location')).toBe('/?error_code=oauth_email_unverified');

    // 16. Strict CORS: untrusted origin gets NO ACAO/ACAC; OPTIONS returns 403; Bitwarden API never emits ACAC
    const evilOpt = await req('/api/config', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example' },
    });
    expect(evilOpt.status).toBe(403);
    expect(evilOpt.headers.get('Access-Control-Allow-Origin')).toBeNull();

    const evilApi = await req('/api/config', { headers: { Origin: 'https://evil.example' } });
    expect(evilApi.headers.get('Access-Control-Allow-Origin')).toBeNull();
    expect(evilApi.headers.get('Access-Control-Allow-Credentials')).toBeNull();

    const extApi = await req('/api/config', {
      headers: { Origin: 'chrome-extension://nngceckbapebfimnlniiiahkandclblb' },
    });
    expect(extApi.headers.get('Access-Control-Allow-Origin')).toBe(
      'chrome-extension://nngceckbapebfimnlniiiahkandclblb',
    );
    expect(extApi.headers.get('Access-Control-Allow-Credentials')).toBeNull();

    // 17. Cross-origin / missing-CSRF Portal POST rejected (403)
    const meRes = await req('/portal/api/me', { headers: { Cookie: portalCookie } });
    const { csrfToken } = (await meRes.json()) as { csrfToken: string };

    const crossOriginPost = await req('/portal/api/logout', {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example',
        'X-Portal-CSRF': csrfToken,
        Cookie: portalCookie,
      },
    });
    expect(crossOriginPost.status).toBe(403);

    const crossSiteFetchPost = await req('/portal/api/logout', {
      method: 'POST',
      headers: {
        Origin: 'https://pass.idma.dev',
        'Sec-Fetch-Site': 'cross-site',
        'X-Portal-CSRF': csrfToken,
        Cookie: portalCookie,
      },
    });
    expect(crossSiteFetchPost.status).toBe(403);

    const missingCsrfPost = await req('/portal/api/logout', {
      method: 'POST',
      headers: {
        Origin: 'https://pass.idma.dev',
        Cookie: portalCookie,
      },
    });
    expect(missingCsrfPost.status).toBe(403);
  });

  it('18-21. Enforces body size limits (413), prototype pollution guard, import/bulk caps, KDF limits, and cross-user isolation', async () => {
    const { req } = createBitwardenHarness();
    const alice = await registerAndLogin(req, 'alice@example.com', 'dev-a');
    const bob = await registerAndLogin(req, 'bob@example.com', 'dev-b');

    // 18. Oversized JSON returns 413 (both with Content-Length and chunked stream without Content-Length)
    const bigString = 'x'.repeat(20 * 1024);
    const bigWithCl = await req('/identity/accounts/prelogin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: bigString }),
    });
    expect(bigWithCl.status).toBe(413);

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(utf8ToBytes('{"email":"' + bigString + '"}'));
        controller.close();
      },
    });
    const bigStream = await req('/identity/accounts/prelogin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: stream,
      // @ts-expect-error duplex required in Node fetch for ReadableStream body
      duplex: 'half',
    });
    expect(bigStream.status).toBe(413);

    // Prototype pollution rejected
    const protoPollute = await req('/api/folders', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alice.access_token}`,
      },
      body: '{"name":"ok","__proto__":{"polluted":true}}',
    });
    expect(protoPollute.status).toBe(400);

    // 19. Oversized bulk IDs (>500) and oversized import (>500 ciphers) rejected
    const tooManyIds = Array.from({ length: 501 }, (_, i) => `id-${i}`);
    const bulkRes = await req('/api/ciphers/delete', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alice.access_token}`,
      },
      body: JSON.stringify({ ids: tooManyIds }),
    });
    expect(bulkRes.status).toBe(400);

    const tooManyCiphers = Array.from({ length: 501 }, () => ({
      type: 1,
      name: '2.x',
    }));
    const importRes = await req('/api/ciphers/import', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alice.access_token}`,
      },
      body: JSON.stringify({ ciphers: tooManyCiphers }),
    });
    expect(importRes.status).toBe(400);

    // 20. Extreme / negative KDF parameters rejected
    const badKdfReg = await req('/identity/accounts/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'kdf-bad@example.com',
        masterPasswordHash: bytesToBase64(randomBytes(32)),
        key: '2.key',
        kdf: 1,
        kdfIterations: 999999,
        kdfMemory: 999999,
        kdfParallelism: 100,
      }),
    });
    expect(badKdfReg.status).toBe(400);

    const badKdfUpdate = await req('/api/accounts/kdf', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alice.access_token}`,
      },
      body: JSON.stringify({
        masterPasswordHash: alice.pwHash,
        newMasterPasswordHash: bytesToBase64(randomBytes(32)),
        key: '2.key',
        kdf: 0,
        kdfIterations: 10, // far below 100,000 minimum
      }),
    });
    expect(badKdfUpdate.status).toBe(400);

    // 21. Cross-user cipher & folder read/update/move/delete rejected
    const aliceFolderRes = await req('/api/folders', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alice.access_token}`,
      },
      body: JSON.stringify({ name: '2.alice_folder' }),
    });
    const aliceFolder = (await aliceFolderRes.json()) as { id: string };

    const aliceCipherRes = await req('/api/ciphers', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${alice.access_token}`,
      },
      body: JSON.stringify({
        type: 1,
        folderId: aliceFolder.id,
        name: '2.alice_secret',
      }),
    });
    const aliceCipher = (await aliceCipherRes.json()) as { id: string };

    expect(
      (
        await req(`/api/folders/${aliceFolder.id}`, {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${bob.access_token}`,
          },
          body: JSON.stringify({ name: '2.hijacked' }),
        })
      ).status,
    ).toBe(404);

    expect(
      (
        await req(`/api/ciphers/${aliceCipher.id}`, {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${bob.access_token}`,
          },
          body: JSON.stringify({ type: 1, name: '2.hijacked' }),
        })
      ).status,
    ).toBe(404);

    // Bob cannot bind his cipher to Alice's folderId
    expect(
      (
        await req('/api/ciphers', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${bob.access_token}`,
          },
          body: JSON.stringify({
            type: 1,
            folderId: aliceFolder.id,
            name: '2.bob_in_alice_folder',
          }),
        })
      ).status,
    ).toBe(400);
  });

  it('22. Rejects silent rebinding of a registered account to another Sheet without Master Password + identity proof', async () => {
    const kv = new MemoryKVStore();
    const serverEncKey = bytesToBase64(randomBytes(32));
    const sheets = new Map<string, Map<string, string[][]>>();
    sheets.set('sht_1', new Map());
    sheets.set('sht_2', new Map());

    let tabSeq = 10;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const bodyStr = typeof init?.body === 'string' ? init.body : '';
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(
          JSON.stringify({ access_token: 'at_alice', refresh_token: 'rt_alice', expires_in: 3600 }),
          { status: 200 },
        );
      }
      if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
        return new Response(
          JSON.stringify({ sub: 'sub-alice-rebind', email: 'alice@gmail.com', email_verified: true }),
          { status: 200 },
        );
      }
      if (url.startsWith('https://www.googleapis.com/drive/v3/files/')) {
        const id = decodeURIComponent(new URL(url).pathname.split('/').pop() ?? '');
        if (sheets.has(id)) {
          return new Response(
            JSON.stringify({
              id,
              name: `Sheet_${id}`,
              mimeType: 'application/vnd.google-apps.spreadsheet',
            }),
            { status: 200 },
          );
        }
      }
      if (url.startsWith('https://sheets.googleapis.com/v4/spreadsheets/')) {
        const parsed = new URL(url);
        const rest = parsed.pathname.replace('/v4/spreadsheets/', '');
        const [rawIdEnc, ...sub] = rest.split('/');
        const sheetId = decodeURIComponent(rawIdEnc!.replace(/:batchUpdate$/, ''));
        const tabs = sheets.get(sheetId)!;
        const subPath = sub.join('/');
        if (method === 'GET' && !subPath) {
          return new Response(
            JSON.stringify({
              sheets: Array.from(tabs.keys()).map((title) => ({
                properties: { sheetId: tabSeq++, title },
              })),
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && rawIdEnc!.endsWith(':batchUpdate')) {
          const b = JSON.parse(bodyStr) as {
            requests: Array<{ addSheet?: { properties: { title: string } } }>;
          };
          for (const r of b.requests) {
            if (r.addSheet) tabs.set(r.addSheet.properties.title, []);
          }
          return new Response('{}', { status: 200 });
        }
        if (subPath.startsWith('values/')) {
          const range = decodeURIComponent(subPath.replace(/^values\//, '').replace(/:append$/, ''));
          const [tabName, cellRange] = range.split('!');
          const rows = tabs.get(tabName!) ?? [];
          tabs.set(tabName!, rows);
          if (method === 'GET') {
            const start = cellRange?.includes('A2') ? 1 : 0;
            const end = cellRange?.endsWith('1') ? 1 : rows.length;
            return new Response(JSON.stringify({ values: rows.slice(start, end) }), { status: 200 });
          }
          if (method === 'PUT') {
            const b = JSON.parse(bodyStr) as { values: string[][] };
            const m = cellRange?.match(/A(\d+)/);
            const idx = m ? Number(m[1]) - 1 : 0;
            b.values.forEach((v, i) => {
              rows[idx + i] = v;
            });
            return new Response('{}', { status: 200 });
          }
          if (method === 'POST' && subPath.endsWith(':append')) {
            const b = JSON.parse(bodyStr) as { values: string[][] };
            rows.push(...b.values);
            return new Response('{}', { status: 200 });
          }
        }
      }
      return new Response('{}', { status: 200 });
    };

    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'rebind-test-jwt-secret-at-least-32-bytes!',
      SERVER_ENC_KEY: serverEncKey,
      GOOGLE_OAUTH_CLIENT_ID: 'cid',
      GOOGLE_OAUTH_CLIENT_SECRET: 'csec',
    };
    const app = createBitwardenApp({ kvFactory: () => kv, googleFetchImpl: mockFetch });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, {
        ...init,
        headers: { 'CF-Connecting-IP': '203.0.113.10', ...(init.headers ?? {}) },
      }, env);

    const start = await req('/portal/auth/google');
    const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
    const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
    const cb = await req(`/portal/auth/google/callback?code=c1&state=${state}`, {
      headers: { Cookie: bindCookie },
    });
    const cookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
    const { csrfToken } = (await (await req('/portal/api/me', { headers: { Cookie: cookie } })).json()) as {
      csrfToken: string;
    };

    // Connect sht_1 and register Alice (passing the 8-char registration code into Name)
    const selRes = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_1' }),
    });
    expect(selRes.status).toBe(200);
    const { registration } = (await selRes.json()) as {
      registration: { code: string };
    };
    const alicePw = bytesToBase64(randomBytes(32));
    const regRes = await req('/identity/accounts/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        name: registration.code,
        masterPasswordHash: alicePw,
        key: '2.key',
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(regRes.status).toBe(200);

    // Silent rebind to sht_2 without masterPasswordHash -> 403!
    const silentRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_2' }),
    });
    expect(silentRebind.status).toBe(403);

    // Rebind to sht_2 even with masterPasswordHash fails if sht_2 doesn't contain matching user identity!
    const emptyTargetRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_2', masterPasswordHash: alicePw }),
    });
    expect(emptyTargetRebind.status).toBe(403);

    // Copy Alice's user row to sht_2 (simulating restored Sheet backup), then rebind with valid masterPasswordHash -> 200!
    sheets.get('sht_2')!.set('BW_Users', [...(sheets.get('sht_1')!.get('BW_Users') ?? [])]);
    const validRebind = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_2', masterPasswordHash: alicePw }),
    });
    expect(validRebind.status).toBe(200);
  });

  it('25-26. Fails closed on weak/missing secrets, prevents secret leaks in logs/UI, and supports explicit legacy migration + key rotation', async () => {
    const kv = new MemoryKVStore();
    const app = createBitwardenApp({ kvFactory: () => kv });

    // 25. Weak/missing secrets fail closed (500)
    const weakJwtRes = await app.request('https://vault.hugo.test/health', {}, {
      BW_KV: kv,
      JWT_SECRET: 'short',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
    });
    expect(weakJwtRes.status).toBe(500);

    const placeholderRes = await app.request('https://vault.hugo.test/health', {}, {
      BW_KV: kv,
      JWT_SECRET: 'replace-with-random-48-byte-base64-secret',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
    });
    expect(placeholderRes.status).toBe(500);

    const unencryptedProdRes = await app.request('https://vault.hugo.test/health', {}, {
      BW_KV: kv,
      JWT_SECRET: 'valid-jwt-secret-with-32-plus-bytes-entropy!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      ENCRYPT_SHEET_AT_REST: 'false',
    });
    expect(unencryptedProdRes.status).toBe(500);

    // 26. Strict CSP without unsafe-inline, no innerHTML in Portal JS, no secrets in error responses
    const portalHome = await app.request('https://vault.hugo.test/', {}, {
      BW_KV: kv,
      JWT_SECRET: 'valid-jwt-secret-with-32-plus-bytes-entropy!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
    });
    expect(portalHome.status).toBe(200);
    const csp = portalHome.headers.get('Content-Security-Policy') ?? '';
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(PORTAL_JS).not.toMatch(/\.innerHTML\s*=/);

    const { redactSensitiveText } = await import('../src/security/audit.js');
    const redacted = redactSensitiveText(
      'Authorization: Bearer my-jwt-token client_secret=GOCSPX-abc123 refresh_token=1//xyz987 v2.gcm.k1.iv.ct',
    );
    expect(redacted).not.toContain('my-jwt-token');
    expect(redacted).not.toContain('GOCSPX-abc123');
    expect(redacted).not.toContain('1//xyz987');
    expect(redacted).not.toContain('v2.gcm.k1.iv.ct');

    // Legacy migration tool & Key rotation (v1.gcm / v2.gcm.k0 -> v2.gcm.k1)
    const oldKey = bytesToBase64(randomBytes(32));
    const newKey = bytesToBase64(randomBytes(32));
    const user = makeValidUser();
    const folder = makeValidFolder();
    const cipher = makeValidCipher();
    const v1CipherCell = await encryptAesGcm(
      base64ToBytes(oldKey),
      utf8ToBytes(JSON.stringify(cipher)),
      `hugo-bw:sheet:cipher:v1:${cipher.id}`,
    );

    const sheetTabs: Record<string, string[][]> = {
      BW_Users: [
        ['id', 'updated_at', 'data_json'],
        [user.id, user.updatedAt, JSON.stringify(user)],
      ],
      BW_Folders: [
        ['id', 'revision_date', 'data_json'],
        [folder.id, folder.revisionDate, JSON.stringify(folder)],
      ],
      BW_Ciphers: [
        ['id', 'revision_date', 'deleted_date', 'data_json'],
        [cipher.id, cipher.revisionDate, '', v1CipherCell],
      ],
      BW_AuditLogs: [['timestamp', 'event', 'device_id', 'ip_hash', 'status', 'detail']],
    };
    const updatedCells: Array<{ range: string; values: string[][] }> = [];
    const migrationFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const bodyStr = typeof init?.body === 'string' ? init.body : '';
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(JSON.stringify({ access_token: 'tok', expires_in: 3600 }), { status: 200 });
      }
      if (url.includes('/values:batchUpdate')) {
        const parsed = JSON.parse(bodyStr) as { data: Array<{ range: string; values: string[][] }> };
        updatedCells.push(...parsed.data);
        return new Response('{}', { status: 200 });
      }
      if (url.includes('/values/')) {
        const m = decodeURIComponent(url).match(/\/values\/([^!?:]+)/);
        const tab = m?.[1] ?? '';
        const rows = sheetTabs[tab] ?? [];
        if (method === 'GET') {
          return new Response(JSON.stringify({ values: rows.slice(1) }), { status: 200 });
        }
        return new Response('{}', { status: 200 });
      }
      return new Response('{}', { status: 200 });
    };

    const pem = await generateMockSaPem();
    const keyring = parseServerKeyring(newKey, 'k1', `k0:${oldKey}`);
    let backupSaved = false;

    const migResult = await migrateLegacySheetEncryption({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail: 'sa@test.iam.gserviceaccount.com',
        privateKeyPem: pem,
        spreadsheetId: 'legacy-sheet-1',
        kv: new MemoryKVStore(),
        serverEncKey: keyring,
        fetchImpl: migrationFetch,
      },
      targetKeyring: keyring,
      confirmMigration: true,
      reencryptV1ToV2: true,
      onBackup: async (backup) => {
        expect(backup.usersRows).toHaveLength(1);
        backupSaved = true;
      },
    });
    expect(backupSaved).toBe(true);
    expect(migResult.usersMigrated).toBe(1);
    expect(migResult.foldersMigrated).toBe(1);
    expect(migResult.ciphersMigrated).toBe(1);
    expect(updatedCells.every((u) => u.values[0]![0]!.startsWith('v2.gcm.k1.'))).toBe(true);
  });
});
