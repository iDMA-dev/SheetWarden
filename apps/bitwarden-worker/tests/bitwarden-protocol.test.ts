import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  generateTotpCode,
  randomBytes,
} from '@hugo-pass/crypto-core';
import {
  GoogleSheetsBitwardenAdapter,
  MemoryBitwardenStorage,
  MemoryKVStore,
  createBitwardenApp,
} from '../src/index.js';
import { encryptAtRest } from '../src/security/crypto.js';
import type { BitwardenWorkerEnv } from '../src/types.js';

function createHarness(overrides: Partial<BitwardenWorkerEnv> = {}) {
  const kv = new MemoryKVStore();
  const serverEncKey = bytesToBase64(randomBytes(32));
  const storage = new MemoryBitwardenStorage(serverEncKey);
  const env: BitwardenWorkerEnv = {
    BW_KV: kv,
    JWT_SECRET: 'bw-jwt-secret-at-least-32-characters-long',
    SERVER_ENC_KEY: serverEncKey,
    ENCRYPT_SHEET_AT_REST: 'true',
    ...overrides,
  };

  const app = createBitwardenApp({
    storageFactory: () => storage,
    kvFactory: () => kv,
  });

  async function req(
    path: string,
    init: RequestInit & { ip?: string } = {},
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    if (!headers.has('CF-Connecting-IP')) {
      headers.set('CF-Connecting-IP', init.ip ?? '203.0.113.50');
    }
    return app.request(`https://vault.hugo.test${path}`, { ...init, headers }, env);
  }

  return { app, kv, storage, env, req };
}

describe('Bitwarden-Compatible Cloudflare Worker Protocol', () => {
  it('supports /api/config, 2-step registration, single-user lock, prelogin, login, 2FA, folders, ciphers, sync, and sheet encryption', async () => {
    const { req, storage } = createHarness({
      ALLOWED_EMAIL: 'hugo@example.com',
    });

    // 1. /api/config returns environment URLs matching request origin
    const cfgRes = await req('/api/config');
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as {
      object: string;
      environment: { api: string; identity: string; vault: string };
    };
    expect(cfg.object).toBe('config');
    expect(cfg.environment.api).toBe('https://vault.hugo.test/api');
    expect(cfg.environment.identity).toBe('https://vault.hugo.test/identity');

    // 2. ALLOWED_EMAIL blocks unauthorized registration
    const blockedEmailRes = await req(
      '/identity/accounts/register/send-verification-email',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'stranger@example.com' }),
      },
    );
    expect(blockedEmailRes.status).toBe(403);

    // 3. Modern 2-step Bitwarden registration
    const sendVerifyRes = await req(
      '/identity/accounts/register/send-verification-email',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'hugo@example.com' }),
      },
    );
    expect(sendVerifyRes.status).toBe(200);
    const emailVerificationToken = (await sendVerifyRes.json()) as string;
    expect(typeof emailVerificationToken).toBe('string');

    const clientMasterHash = bytesToBase64(randomBytes(32));
    const encryptedUserKey = '2.mock_iv|mock_ct|mock_mac';
    const finishRes = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'hugo@example.com',
        name: 'Hugo',
        masterPasswordHash: clientMasterHash,
        masterPasswordHint: 'no hint',
        userSymmetricKey: encryptedUserKey,
        emailVerificationToken,
        kdf: 1, // Argon2id
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
        keys: {
          publicKey: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A',
          encryptedPrivateKey: '2.priv_iv|priv_ct|priv_mac',
        },
      }),
    });
    expect(finishRes.status).toBe(200);

    // Second registration rejected (single-user vault locked)
    const secondUserRes = await req('/identity/accounts/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'hugo@example.com',
        masterPasswordHash: clientMasterHash,
        key: encryptedUserKey,
      }),
    });
    expect(secondUserRes.status).toBe(400);

    // 4. Prelogin returns user's Argon2id params
    const preloginRes = await req('/identity/accounts/prelogin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'hugo@example.com' }),
    });
    expect(preloginRes.status).toBe(200);
    expect(await preloginRes.json()).toEqual({
      kdf: 1,
      kdfIterations: 3,
      kdfMemory: 64,
      kdfParallelism: 4,
      kdfSettings: {
        kdfType: 1,
        iterations: 3,
        memory: 64,
        parallelism: 4,
      },
      salt: null,
    });

    // 5. Rate-limiting on wrong password
    for (let i = 0; i < 5; i++) {
      const fail = await req('/identity/connect/token', {
        method: 'POST',
        ip: '198.51.100.77',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'hugo@example.com',
          password: 'wrong-password-hash',
          deviceIdentifier: 'attacker-dev',
        }).toString(),
      });
      expect(fail.status).toBe(400);
    }
    const rateLimited = await req('/identity/connect/token', {
      method: 'POST',
      ip: '198.51.100.77',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'hugo@example.com',
        password: clientMasterHash,
        deviceIdentifier: 'attacker-dev',
      }).toString(),
    });
    expect(rateLimited.status).toBe(429);

    // 6. Valid login via form-urlencoded
    const loginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'hugo@example.com',
        password: clientMasterHash,
        scope: 'api offline_access',
        client_id: 'browser',
        deviceType: '9',
        deviceIdentifier: 'chrome-ext-1',
        deviceName: 'Chrome macOS',
      }).toString(),
    });
    expect(loginRes.status).toBe(200);
    const loginData = (await loginRes.json()) as {
      access_token: string;
      refresh_token: string;
      Key: string;
      Kdf: number;
    };
    expect(loginData.Key).toBe(encryptedUserKey);
    expect(loginData.Kdf).toBe(1);

    // 7. Enable 2FA TOTP
    const getAuthRes = await req('/api/two-factor/get-authenticator', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginData.access_token}`,
      },
      body: JSON.stringify({ masterPasswordHash: clientMasterHash }),
    });
    expect(getAuthRes.status).toBe(200);
    const { key: totpSecret } = (await getAuthRes.json()) as { key: string };

    const t0 = Date.now();
    const realNow = Date.now;
    Date.now = () => t0;
    try {
      const code0 = generateTotpCode(totpSecret, { timestampMs: t0 }).code;
      const enableRes = await req('/api/two-factor/authenticator', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${loginData.access_token}`,
        },
        body: JSON.stringify({
          masterPasswordHash: clientMasterHash,
          key: totpSecret,
          token: code0,
        }),
      });
      expect(enableRes.status).toBe(200);
      const enabledJson = (await enableRes.json()) as {
        enabled: boolean;
        recoveryCode: string;
      };
      expect(enabledJson.enabled).toBe(true);
      expect(enabledJson.recoveryCode.length).toBeGreaterThan(10);

      // Login without 2FA -> HTTP 400 + TwoFactorProviders: ["0"]
      const challengeRes = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'hugo@example.com',
          password: clientMasterHash,
          deviceIdentifier: 'mac-desktop-1',
          deviceName: 'MacBook Pro',
        }).toString(),
      });
      expect(challengeRes.status).toBe(400);
      const challengeJson = (await challengeRes.json()) as {
        TwoFactorProviders: string[];
        error_description: string;
      };
      expect(challengeJson.TwoFactorProviders).toEqual(['0']);
      expect(challengeJson.error_description).toBe('Two factor required.');

      // Replaying code0 (used during setup) is rejected!
      const replayRes = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'hugo@example.com',
          password: clientMasterHash,
          deviceIdentifier: 'mac-desktop-1',
          twoFactorProvider: '0',
          twoFactorToken: code0,
        }).toString(),
      });
      expect(replayRes.status).toBe(400);

      // Next 30s window TOTP succeeds + issues TwoFactorToken when remembered
      const t1 = t0 + 31_000;
      Date.now = () => t1;
      const code1 = generateTotpCode(totpSecret, { timestampMs: t1 }).code;
      const ok2faRes = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'hugo@example.com',
          password: clientMasterHash,
          deviceIdentifier: 'mac-desktop-1',
          deviceName: 'MacBook Pro',
          twoFactorProvider: '0',
          twoFactorToken: code1,
          twoFactorRemember: '1',
        }).toString(),
      });
      expect(ok2faRes.status).toBe(200);
      const session2 = (await ok2faRes.json()) as {
        access_token: string;
        refresh_token: string;
        TwoFactorToken: string;
      };
      expect(session2.TwoFactorToken).toBeTruthy();

      // Remembered device (provider 5) logs in without new TOTP
      const remRes = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'hugo@example.com',
          password: clientMasterHash,
          deviceIdentifier: 'mac-desktop-1',
          twoFactorProvider: '5',
          twoFactorToken: session2.TwoFactorToken,
        }).toString(),
      });
      expect(remRes.status).toBe(200);

      // 8. Folders & Ciphers CRUD (both flat and wrapped /create payload)
      const authHeaders = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session2.access_token}`,
      };
      const folderRes = await req('/api/folders', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ name: '2.folder_encrypted_name' }),
      });
      expect(folderRes.status).toBe(200);
      const folder = (await folderRes.json()) as { id: string; object: string };
      expect(folder.object).toBe('folder');

      const cipherRes = await req('/api/ciphers/create', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          cipher: {
            type: 1,
            folderId: folder.id,
            name: '2.cipher_name_enc',
            login: {
              username: '2.user_enc',
              password: '2.pass_enc',
              totp: '2.totp_secret_enc',
              uris: [{ uri: '2.uri_enc', match: null }],
            },
          },
          collectionIds: [],
        }),
      });
      expect(cipherRes.status).toBe(200);
      const cipher = (await cipherRes.json()) as { id: string; object: string };
      expect(cipher.object).toBe('cipherDetails');

      // Soft delete -> restore -> permanent delete
      const softDel = await req(`/api/ciphers/${cipher.id}/delete`, {
        method: 'PUT',
        headers: authHeaders,
      });
      expect(softDel.status).toBe(200);
      expect(((await softDel.json()) as { deletedDate: string | null }).deletedDate).toBeTruthy();

      const restore = await req(`/api/ciphers/${cipher.id}/restore`, {
        method: 'PUT',
        headers: authHeaders,
      });
      expect(restore.status).toBe(200);
      expect(((await restore.json()) as { deletedDate: string | null }).deletedDate).toBeNull();

      // /api/sync returns full Bitwarden structure with premium=true
      const syncRes = await req('/api/sync', { headers: authHeaders });
      expect(syncRes.status).toBe(200);
      const syncData = (await syncRes.json()) as {
        object: string;
        profile: { premium: boolean; twoFactorEnabled: boolean };
        folders: unknown[];
        ciphers: unknown[];
      };
      expect(syncData.object).toBe('sync');
      expect(syncData.profile.premium).toBe(true);
      expect(syncData.profile.twoFactorEnabled).toBe(true);
      expect(syncData.folders).toHaveLength(1);
      expect(syncData.ciphers).toHaveLength(1);

      // 9. Verify Layer-2 encryption at rest in storage (no plaintext in Sheet cells)
      const rawCipherCell = storage.rawCiphers.get(cipher.id)!;
      expect(rawCipherCell.startsWith('v2.gcm.k1.')).toBe(true);
      expect(rawCipherCell).not.toContain('2.pass_enc');
      const rawUserCell = Array.from(storage.rawUsers.values())[0]!;
      expect(rawUserCell).not.toContain(totpSecret);

      // Permanent delete cipher
      const hardDel = await req(`/api/ciphers/${cipher.id}`, {
        method: 'DELETE',
        headers: authHeaders,
      });
      expect(hardDel.status).toBe(200);
      expect(storage.rawCiphers.size).toBe(0);

      // 10. Password rotation invalidates securityStamp -> old JWT fails!
      const newMasterHash = bytesToBase64(randomBytes(32));
      const pwChange = await req('/api/accounts/password', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          masterPasswordHash: clientMasterHash,
          newMasterPasswordHash: newMasterHash,
          key: '2.rewrapped_key',
        }),
      });
      expect(pwChange.status).toBe(200);

      const staleSync = await req('/api/sync', { headers: authHeaders });
      expect(staleSync.status).toBe(401);

      // 11. Recover 2FA using recoveryCode
      const recoverRes = await req('/api/two-factor/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'hugo@example.com',
          masterPasswordHash: newMasterHash,
          recoveryCode: enabledJson.recoveryCode,
        }),
      });
      expect(recoverRes.status).toBe(200);
    } finally {
      Date.now = realNow;
    }
  });

  it('GoogleSheetsBitwardenAdapter encrypts rows at rest, uses RAW writes, and tombstones deletes in place without deleteDimension', async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    );
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey));
    const pem = `-----BEGIN PRIVATE KEY-----\n${bytesToBase64(pkcs8)}\n-----END PRIVATE KEY-----`;

    const serverEncKey = bytesToBase64(randomBytes(32));
    const makeMockCipherRow = async (id: string) => {
      const record = {
        id,
        userId: 'u-1',
        type: 1,
        folderId: null,
        organizationId: null,
        name: '2.mock',
        notes: null,
        fields: null,
        login: null,
        secureNote: null,
        card: null,
        identity: null,
        favorite: false,
        reprompt: 0,
        passwordHistory: null,
        creationDate: '2026-12-14T00:00:00Z',
        revisionDate: '2026-12-14T00:00:00Z',
        deletedDate: null,
      };
      const enc = await encryptAtRest(
        serverEncKey,
        JSON.stringify(record),
        `hugo-bw:sheet:cipher:v1:${id}`,
        'sheet',
      );
      return [id, '2026-12-14T00:00:00Z', '', enc];
    };
    const encryptedMockRows = await Promise.all([
      makeMockCipherRow('c-1'),
      makeMockCipherRow('c-2'),
      makeMockCipherRow('c-3'),
    ]);

    const calls: Array<{ url: string; method: string; body?: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : undefined;
      calls.push({ url, method, body });

      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(
          JSON.stringify({ access_token: 'mock-token', expires_in: 3600 }),
          { status: 200 },
        );
      }
      if (url.includes('fields=sheets.properties')) {
        return new Response(
          JSON.stringify({
            sheets: [
              { properties: { sheetId: 101, title: 'BW_Users' } },
              { properties: { sheetId: 102, title: 'BW_Ciphers' } },
              { properties: { sheetId: 103, title: 'BW_Folders' } },
              { properties: { sheetId: 104, title: 'BW_AuditLogs' } },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('BW_Ciphers!A2%3AD')) {
        return new Response(
          JSON.stringify({
            values: encryptedMockRows,
          }),
          { status: 200 },
        );
      }
      if (url.includes('BW_Ciphers!A2%3AA')) {
        return new Response(
          JSON.stringify({ values: [['c-1'], ['c-2'], ['c-3']] }),
          { status: 200 },
        );
      }
      if (url.includes('/values/')) {
        return new Response(JSON.stringify({ values: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    };

    const adapter = new GoogleSheetsBitwardenAdapter({
      serviceAccountEmail: 'bot@test.iam.gserviceaccount.com',
      privateKeyPem: pem,
      spreadsheetId: 'sheet-bw-1',
      kv: new MemoryKVStore(),
      serverEncKey,
      fetchImpl: mockFetch,
    });

    await adapter.ensureSchema();
    await adapter.upsertCiphers([
      {
        id: 'c-4',
        userId: 'u-1',
        type: 1,
        folderId: null,
        organizationId: null,
        name: '2.secret',
        notes: null,
        fields: null,
        login: { password: '2.pw' },
        secureNote: null,
        card: null,
        identity: null,
        favorite: false,
        reprompt: 0,
        passwordHistory: null,
        creationDate: '2026-12-14T00:00:00Z',
        revisionDate: '2026-12-14T00:00:00Z',
        deletedDate: null,
      },
    ]);

    const appendCall = calls.find(
      (c) => c.url.includes('BW_Ciphers') && c.url.includes(':append'),
    );
    expect(appendCall?.url).toContain('valueInputOption=RAW');
    expect(appendCall?.body).toContain('v2.gcm.k1.');
    expect(appendCall?.body).not.toContain('2.secret');

    // Delete rows c-1 (sheet row 2) and c-3 (sheet row 4) -> must tombstone in-place via /values:batchUpdate with zero deleteDimension calls
    await adapter.deleteCiphers('u-1', ['c-1', 'c-3']);
    const delDimCall = calls.find(
      (c) => c.url.includes(':batchUpdate') && c.body?.includes('deleteDimension'),
    );
    expect(delDimCall).toBeUndefined();
    const tombstoneCall = calls.find(
      (c) => c.url.includes('/values:batchUpdate') && c.body?.includes('__DELETED__'),
    );
    expect(tombstoneCall).toBeTruthy();
    expect(tombstoneCall?.url).not.toContain('append');
    const parsedDel = JSON.parse(tombstoneCall!.body!) as {
      valueInputOption: string;
      data: Array<{ range: string; values: string[][] }>;
    };
    expect(parsedDel.valueInputOption).toBe('RAW');
    expect(parsedDel.data).toEqual([
      { range: 'BW_Ciphers!A2:D2', values: [['__DELETED__', '', '', '']] },
      { range: 'BW_Ciphers!A4:D4', values: [['__DELETED__', '', '', '']] },
    ]);
  });

  it('supports Bitwarden Desktop knowndevice, prelogin/password, and userAsymmetricKeys on register/finish', async () => {
    const { req, storage } = createHarness({
      ALLOWED_EMAIL: 'modern@example.com',
    });

    // 1. knowndevice endpoints return 200 true
    const knownApiRes = await req('/api/devices/knowndevice');
    expect(knownApiRes.status).toBe(200);
    expect(await knownApiRes.json()).toBe(true);

    const knownDirectRes = await req('/devices/knowndevice');
    expect(knownDirectRes.status).toBe(200);
    expect(await knownDirectRes.json()).toBe(true);

    // 2. prelogin/password returns default KDF before registration
    for (const path of [
      '/identity/accounts/prelogin/password',
      '/api/accounts/prelogin/password',
    ]) {
      const preRes = await req(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'modern@example.com' }),
      });
      expect(preRes.status).toBe(200);
      expect(await preRes.json()).toEqual({
        kdf: 0,
        kdfIterations: 600000,
        kdfMemory: null,
        kdfParallelism: null,
        kdfSettings: {
          kdfType: 0,
          iterations: 600000,
          memory: null,
          parallelism: null,
        },
        salt: null,
      });
    }

    // 3. register/finish accepts userAsymmetricKeys without legacy keys
    const sendVerifyRes = await req(
      '/identity/accounts/register/send-verification-email',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'modern@example.com' }),
      },
    );
    expect(sendVerifyRes.status).toBe(200);
    const emailVerificationToken = (await sendVerifyRes.json()) as string;

    const finishRes = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'modern@example.com',
        name: 'Modern Client',
        masterPasswordHash: bytesToBase64(randomBytes(32)),
        userSymmetricKey: '2.mock_iv|mock_ct|mock_mac',
        emailVerificationToken,
        kdf: 1,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
        userAsymmetricKeys: {
          publicKey: 'pub-modern',
          encryptedPrivateKey: '2.priv-modern',
        },
      }),
    });
    expect(finishRes.status).toBe(200);

    const saved = await storage.getUserByEmail('modern@example.com');
    expect(saved?.publicKey).toBe('pub-modern');
    expect(saved?.privateKey).toBe('2.priv-modern');

    // 4. prelogin/password returns registered user's custom KDF params
    const postPreRes = await req('/identity/accounts/prelogin/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'modern@example.com' }),
    });
    expect(postPreRes.status).toBe(200);
    expect(await postPreRes.json()).toEqual({
      kdf: 1,
      kdfIterations: 3,
      kdfMemory: 64,
      kdfParallelism: 4,
      kdfSettings: {
        kdfType: 1,
        iterations: 3,
        memory: 64,
        parallelism: 4,
      },
      salt: null,
    });
  });
});
