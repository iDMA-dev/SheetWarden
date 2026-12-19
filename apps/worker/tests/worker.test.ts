import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  bytesToBase64Url,
  deriveKeyHierarchy,
  encryptVaultItem,
  generateItemId,
  generateKdfSalt,
  generateRecoveryCodes,
  generateSecretKey,
  generateTotpCode,
  generateTotpSecret,
  generateVaultId,
  generateVaultKey,
  randomBytes,
  wrapVaultKey,
} from '@hugo-pass/crypto-core';
import {
  GoogleSheetsStorageAdapter,
  MemoryKVStore,
  MemoryStorageAdapter,
  createApp,
} from '../src/index.js';
import type { WorkerEnv } from '../src/types.js';

const FAST_KDF = { alg: 'argon2id' as const, m: 4096, t: 2, p: 1 };

function createTestHarness() {
  const serverEncKey = bytesToBase64(randomBytes(32));
  const storage = new MemoryStorageAdapter(serverEncKey);
  const kv = new MemoryKVStore();
  const env: WorkerEnv = {
    HUGO_PASS_KV: kv,
    SETUP_TOKEN: 'setup-secret-token-123456',
    JWT_SECRET: 'jwt-signing-secret-at-least-32-bytes-long',
    SERVER_ENC_KEY: serverEncKey,
    ALLOWED_ORIGINS: 'chrome-extension://*,http://localhost:*',
  };

  const app = createApp({
    storageFactory: () => storage,
    kvFactory: () => kv,
  });

  async function req(
    path: string,
    init: RequestInit & { ip?: string } = {},
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    if (!headers.has('CF-Connecting-IP')) {
      headers.set('CF-Connecting-IP', init.ip ?? '203.0.113.10');
    }
    return app.request(path, { ...init, headers }, env);
  }

  return { app, storage, kv, env, req };
}

describe('Cloudflare Worker API', () => {
  it('enforces setup, auth, 2FA anti-replay, recovery codes, refresh reuse detection, sync & conflict', async () => {
    const { req, storage } = createTestHarness();
    const email = 'hugo@example.com';
    const masterPassword = 'My-Ultra-Strong-Password!2026';
    const secretKey = generateSecretKey();
    const vaultId = generateVaultId();
    const kdfSalt = generateKdfSalt();
    const vaultKey = generateVaultKey();
    const totpSecret = generateTotpSecret();
    const recoveryCodes = generateRecoveryCodes(8);

    const { masterEncryptionKey, clientAuthProof } = deriveKeyHierarchy({
      masterPassword,
      secretKey,
      email,
      kdfSalt,
      kdfParams: FAST_KDF,
    });
    const encryptedVaultKey = await wrapVaultKey(masterEncryptionKey, vaultKey, vaultId);

    const setupBody = {
      vaultId,
      email,
      kdfParams: FAST_KDF,
      kdfSalt: bytesToBase64Url(kdfSalt),
      clientAuthProof,
      encryptedVaultKey,
      totpSecret,
      recoveryCodes,
    };

    // Bad setup token -> 403
    const badSetup = await req('/api/v1/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Setup-Token': 'wrong' },
      body: JSON.stringify(setupBody),
    });
    expect(badSetup.status).toBe(403);

    // Valid setup -> 201
    const goodSetup = await req('/api/v1/setup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Setup-Token': 'setup-secret-token-123456',
      },
      body: JSON.stringify(setupBody),
    });
    expect(goodSetup.status).toBe(201);

    // Double setup -> 409
    const doubleSetup = await req('/api/v1/setup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Setup-Token': 'setup-secret-token-123456',
      },
      body: JSON.stringify(setupBody),
    });
    expect(doubleSetup.status).toBe(409);

    // Ensure TOTP secret & authRecord are encrypted at rest in storage
    expect(storage.rawAuthRecord).toMatch(/^v2\.gcm\.k1\./);
    expect(storage.rawAuthRecord).not.toContain(totpSecret);
    expect((await storage.getAuthRecord())?.encryptedTotpSecret).not.toContain(totpSecret);

    // Fetch auth params
    const paramsRes = await req('/api/v1/auth/params', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    expect(paramsRes.status).toBe(200);
    const paramsJson = (await paramsRes.json()) as { vaultId: string };
    expect(paramsJson.vaultId).toBe(vaultId);

    // Rate limiting after 5 wrong passwords from attacker IP
    for (let i = 0; i < 5; i++) {
      const fail = await req('/api/v1/auth/login', {
        method: 'POST',
        ip: '198.51.100.99',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, clientAuthProof: 'wrong-proof-1234567890' }),
      });
      expect(fail.status).toBe(401);
    }
    const rateLimited = await req('/api/v1/auth/login', {
      method: 'POST',
      ip: '198.51.100.99',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, clientAuthProof }),
    });
    expect(rateLimited.status).toBe(429);
    expect(rateLimited.headers.get('Retry-After')).toBeTruthy();

    // Valid login from normal IP
    const loginRes = await req('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, clientAuthProof }),
    });
    expect(loginRes.status).toBe(200);
    const { mfaChallengeToken } = (await loginRes.json()) as {
      mfaChallengeToken: string;
    };

    // Wrong 2FA code -> 401
    const bad2fa = await req('/api/v1/auth/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeToken,
        totpCode: '000000',
        deviceName: 'MacBook Pro',
        devicePlatform: 'macos',
      }),
    });
    expect(bad2fa.status).toBe(401);

    // Valid 2FA TOTP -> 200
    const { code: totp1 } = generateTotpCode(totpSecret);
    const ok2fa = await req('/api/v1/auth/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeToken,
        totpCode: totp1,
        deviceName: 'MacBook Pro',
        devicePlatform: 'macos',
      }),
    });
    expect(ok2fa.status).toBe(200);
    const session1 = (await ok2fa.json()) as {
      accessToken: string;
      refreshToken: string;
      deviceId: string;
    };

    // Replaying the same TOTP code in a second login within the same 30s window -> 401
    const login2 = await req('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, clientAuthProof }),
    });
    const { mfaChallengeToken: mfa2 } = (await login2.json()) as {
      mfaChallengeToken: string;
    };
    const replayRes = await req('/api/v1/auth/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeToken: mfa2,
        totpCode: totp1,
        deviceName: 'Chrome Extension',
        devicePlatform: 'chrome-extension',
      }),
    });
    expect(replayRes.status).toBe(401);

    // Recovery code login works once, then fails if reused
    const recRes = await req('/api/v1/auth/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeToken: mfa2,
        recoveryCode: recoveryCodes[0],
        deviceName: 'Chrome Extension',
        devicePlatform: 'chrome-extension',
      }),
    });
    expect(recRes.status).toBe(200);
    const recJson = (await recRes.json()) as {
      accessToken: string;
      deviceId: string;
      remainingRecoveryCodes: number;
    };
    expect(recJson.remainingRecoveryCodes).toBe(7);

    // Reuse same recovery code on new login -> 401
    const login3 = await req('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, clientAuthProof }),
    });
    const { mfaChallengeToken: mfa3 } = (await login3.json()) as {
      mfaChallengeToken: string;
    };
    const reuseRec = await req('/api/v1/auth/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mfaChallengeToken: mfa3,
        recoveryCode: recoveryCodes[0],
        deviceName: 'Attacker',
        devicePlatform: 'web',
      }),
    });
    expect(reuseRec.status).toBe(401);

    // Push encrypted item & test optimistic locking conflict
    const itemId = generateItemId();
    const ct1 = await encryptVaultItem(vaultKey, vaultId, itemId, 1, {
      type: 'login',
      title: 'Gmail',
      username: 'hugo@gmail.com',
      password: 'gmail-password-1',
      urls: ['https://accounts.google.com'],
    });
    const push1 = await req('/api/v1/vault/items', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session1.accessToken}`,
      },
      body: JSON.stringify({
        mutations: [
          {
            itemId,
            expectedVersion: 0,
            updatedAt: Date.now(),
            deleted: false,
            ciphertext: ct1,
          },
        ],
      }),
    });
    expect(push1.status).toBe(200);
    const push1Json = (await push1.json()) as { vaultRevision: number };
    expect(push1Json.vaultRevision).toBe(1);

    // Stale expectedVersion=0 -> 409 Conflict
    const conflictPush = await req('/api/v1/vault/items', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${recJson.accessToken}`,
      },
      body: JSON.stringify({
        mutations: [
          {
            itemId,
            expectedVersion: 0,
            updatedAt: Date.now(),
            deleted: false,
            ciphertext: ct1,
          },
        ],
      }),
    });
    expect(conflictPush.status).toBe(409);

    // Refresh token rotation & reuse detection
    const refresh1 = await req('/api/v1/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        deviceId: session1.deviceId,
        refreshToken: session1.refreshToken,
      }),
    });
    expect(refresh1.status).toBe(200);
    const rotated = (await refresh1.json()) as {
      accessToken: string;
      refreshToken: string;
    };

    // Reusing OLD refreshToken triggers automatic device revocation!
    const reuseRefresh = await req('/api/v1/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        deviceId: session1.deviceId,
        refreshToken: session1.refreshToken,
      }),
    });
    expect(reuseRefresh.status).toBe(401);

    // Even the newly issued access token for session1 is now rejected!
    const revCheck = await req('/api/v1/vault/revision', {
      headers: { Authorization: `Bearer ${rotated.accessToken}` },
    });
    expect(revCheck.status).toBe(401);

    // Audit logs recorded the reuse alert
    const auditRes = await req('/api/v1/audit?limit=20', {
      headers: { Authorization: `Bearer ${recJson.accessToken}` },
    });
    expect(auditRes.status).toBe(200);
    const auditJson = (await auditRes.json()) as {
      entries: Array<{ event: string; status: string }>;
    };
    expect(
      auditJson.entries.some(
        (e) => e.event === 'TOKEN_REFRESH_REUSE_DETECTED' && e.status === 'ALERT',
      ),
    ).toBe(true);
  });

  it('signs Google OAuth2 RS256 JWTs and uses valueInputOption=RAW in GoogleSheetsStorageAdapter', async () => {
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

    const calls: Array<{ url: string; method: string; body?: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : undefined;
      calls.push({ url, method, body });

      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(
          JSON.stringify({ access_token: 'mock-google-token', expires_in: 3600 }),
          { status: 200 },
        );
      }
      if (url.includes('fields=sheets.properties.title')) {
        return new Response(JSON.stringify({ sheets: [] }), { status: 200 });
      }
      if (url.includes('/values/')) {
        return new Response(JSON.stringify({ values: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    };

    const kv = new MemoryKVStore();
    const adapter = new GoogleSheetsStorageAdapter({
      serviceAccountEmail: 'bot@test.iam.gserviceaccount.com',
      privateKeyPem: pem,
      spreadsheetId: 'sheet-123',
      kv,
      serverEncKey: bytesToBase64(randomBytes(32)),
      fetchImpl: mockFetch,
    });

    await adapter.ensureSchema();
    await adapter.upsertItems([
      {
        itemId: 'itm_1',
        version: 1,
        updatedAt: 1734160000,
        deleted: false,
        ciphertext: '=SUM(A1:A2)', // Verify formula-like text goes through RAW untouched
      },
    ]);

    expect(calls.some((c) => c.url === 'https://oauth2.googleapis.com/token')).toBe(true);
    const writeCalls = calls.filter((c) => c.method === 'PUT' || c.method === 'POST');
    const sheetWrites = writeCalls.filter((c) => c.url.includes('/values'));
    expect(sheetWrites.length).toBeGreaterThan(0);
    for (const w of sheetWrites) {
      expect(w.url).toContain('valueInputOption=RAW');
    }
  });
});
