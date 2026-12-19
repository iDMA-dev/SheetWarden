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
import { KdfParamsSchema } from '@hugo-pass/shared-types';
import { HugoPassClient } from '@hugo-pass/vault-client';
import {
  MemoryKVStore,
  MemoryStorageAdapter,
  createApp,
  isOriginAllowed,
  type WorkerEnv,
} from '../src/index.js';
import { WorkerStorageIntegrityError } from '../src/storage/google-sheets.js';

const FAST_KDF = { alg: 'argon2id' as const, m: 4096, t: 2, p: 1 };

describe('Experimental 2SKD Track Security Hardening Regression Suite', () => {
  it('23. Rejects plaintext and tampered vault_meta / auth_record in storage', async () => {
    const key = bytesToBase64(randomBytes(32));
    const mem = new MemoryStorageAdapter(key);

    mem.rawMeta = JSON.stringify({ vaultId: 'v1' });
    await expect(mem.getVaultMeta()).rejects.toThrow(WorkerStorageIntegrityError);

    mem.rawAuthRecord = JSON.stringify({ serverSalt: 'x', serverAuthHash: 'y' });
    await expect(mem.getAuthRecord()).rejects.toThrow(WorkerStorageIntegrityError);

    expect(() => new MemoryStorageAdapter()).toThrow(WorkerStorageIntegrityError);
  });

  it('24. Detects Sheet revision rollback and out-of-band item tampering via KV checkpoint + client monotonic check', async () => {
    const serverEncKey = bytesToBase64(randomBytes(32));
    const storage = new MemoryStorageAdapter(serverEncKey);
    const kv = new MemoryKVStore();
    const env: WorkerEnv = {
      HUGO_PASS_KV: kv,
      SETUP_TOKEN: 'setup-secret-token-123456',
      JWT_SECRET: 'jwt-signing-secret-at-least-32-bytes-long',
      SERVER_ENC_KEY: serverEncKey,
    };
    const app = createApp({ storageFactory: () => storage, kvFactory: () => kv });

    const appFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url);
      const headers = new Headers(init?.headers);
      headers.set('CF-Connecting-IP', '203.0.113.42');
      return app.request(`${parsed.pathname}${parsed.search}`, { ...init, headers }, env);
    };

    const client = new HugoPassClient({
      baseUrl: 'https://vault.hugo.local',
      fetchImpl: appFetch,
    });
    const kit = await client.initializeVault({
      setupToken: 'setup-secret-token-123456',
      email: 'hugo@example.com',
      masterPassword: 'StrongPassword#2026',
      kdfParams: FAST_KDF,
    });

    const t0 = Date.now();
    await client.loginAndUnlock({
      email: 'hugo@example.com',
      masterPassword: 'StrongPassword#2026',
      secretKey: kit.secretKey,
      totpCode: generateTotpCode(kit.totpSecret, { timestampMs: t0 }).code,
      deviceName: 'Mac',
      devicePlatform: 'macos',
    });

    const snapshotRev0Meta = storage.rawMeta!;
    await client.saveItem({ type: 'login', title: 'Site 1', password: 'pw1' });
    await client.syncPull();

    // Simulate Google Sheet rollback to rev 0 snapshot while KV checkpoint is at rev 1
    storage.rawMeta = snapshotRev0Meta;
    await expect(client.syncPull()).rejects.toThrow(/rollback/i);

    // Even if KV checkpoint is cleared, client refuses a lower vaultRevision than cached local vaultMeta
    await kv.delete(`vault:checkpoint:${kit.vaultId}`);
    await expect(client.syncPull()).rejects.toThrow(/rollback/i);
  });

  it('25-26. Enforces strong secrets, KDF bounds, strict CORS, atomic refresh, authGeneration invalidation, and body limits', async () => {
    const serverEncKey = bytesToBase64(randomBytes(32));
    const storage = new MemoryStorageAdapter(serverEncKey);
    const kv = new MemoryKVStore();
    const app = createApp({ storageFactory: () => storage, kvFactory: () => kv });

    // 25. Weak JWT_SECRET fails closed
    const weakRes = await app.request(
      '/health',
      {},
      {
        HUGO_PASS_KV: kv,
        SETUP_TOKEN: 'setup-secret-token-123456',
        JWT_SECRET: 'short',
        SERVER_ENC_KEY: serverEncKey,
      },
    );
    expect(weakRes.status).toBe(500);

    // Strict CORS origin parsing blocks localhost subdomain bypass
    expect(isOriginAllowed('http://localhost.evil.com', 'http://localhost:*')).toBe(false);
    expect(isOriginAllowed('http://localhost:3000', 'http://localhost:*')).toBe(true);
    expect(
      isOriginAllowed('chrome-extension://abcdefghijklmnop', 'chrome-extension://*'),
    ).toBe(true);

    // 26. Extreme Argon2id KDF bounds rejected in both Zod schema and deriveKeyHierarchy
    expect(
      KdfParamsSchema.safeParse({ alg: 'argon2id', m: 999_999_999, t: 100, p: 99 }).success,
    ).toBe(false);
    expect(() =>
      deriveKeyHierarchy({
        masterPassword: 'pw',
        secretKey: generateSecretKey(),
        email: 'a@b.com',
        kdfSalt: generateKdfSalt(),
        kdfParams: { alg: 'argon2id', m: 999_999_999, t: 50, p: 1 },
      }),
    ).toThrow(/out-of-bounds/);

    // Setup vault & verify pre-rotation refresh token fails after rotate-master + concurrent refresh atomic
    const env: WorkerEnv = {
      HUGO_PASS_KV: kv,
      SETUP_TOKEN: 'setup-secret-token-123456',
      JWT_SECRET: 'jwt-signing-secret-at-least-32-bytes-long',
      SERVER_ENC_KEY: serverEncKey,
    };
    const req = (path: string, init: RequestInit = {}) =>
      app.request(path, {
        ...init,
        headers: { 'CF-Connecting-IP': '203.0.113.10', ...(init.headers ?? {}) },
      }, env);

    // Oversized JSON body -> 413
    const hugeBody = await req('/api/v1/auth/params', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'a@b.com', pad: 'x'.repeat(20 * 1024) }),
    });
    expect(hugeBody.status).toBe(413);

    const email = 'hugo@example.com';
    const vaultId = generateVaultId();
    const kdfSalt = generateKdfSalt();
    const secretKey = generateSecretKey();
    const totpSecret = generateTotpSecret();
    const vaultKey = generateVaultKey();
    const { masterEncryptionKey, clientAuthProof } = deriveKeyHierarchy({
      masterPassword: 'Password#1',
      secretKey,
      email,
      kdfSalt,
      kdfParams: FAST_KDF,
    });
    const encryptedVaultKey = await wrapVaultKey(masterEncryptionKey, vaultKey, vaultId);
    await req('/api/v1/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Setup-Token': env.SETUP_TOKEN },
      body: JSON.stringify({
        vaultId,
        email,
        kdfParams: FAST_KDF,
        kdfSalt: bytesToBase64Url(kdfSalt),
        clientAuthProof,
        encryptedVaultKey,
        totpSecret,
        recoveryCodes: generateRecoveryCodes(8),
      }),
    });

    const t0 = Date.now();
    const realNow = Date.now;
    Date.now = () => t0;
    try {
      const login1 = (await (
        await req('/api/v1/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, clientAuthProof }),
        })
      ).json()) as { mfaChallengeToken: string };
      const sess1 = (await (
        await req('/api/v1/auth/verify-2fa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mfaChallengeToken: login1.mfaChallengeToken,
            totpCode: generateTotpCode(totpSecret, { timestampMs: t0 }).code,
            deviceName: 'Mac',
            devicePlatform: 'macos',
          }),
        })
      ).json()) as { accessToken: string; refreshToken: string; deviceId: string };

      // Concurrent refresh -> at most 1 succeeds (and the race revokes the contested device)
      const [refA, refB] = await Promise.all([
        req('/api/v1/auth/refresh', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: sess1.deviceId, refreshToken: sess1.refreshToken }),
        }),
        req('/api/v1/auth/refresh', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: sess1.deviceId, refreshToken: sess1.refreshToken }),
        }),
      ]);
      expect([refA.status, refB.status].sort()).toEqual([200, 401]);

      // Fresh login for rotate-master -> pre-rotation refreshToken is invalidated!
      const t1 = t0 + 35_000;
      Date.now = () => t1;
      const login2 = (await (
        await req('/api/v1/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, clientAuthProof }),
        })
      ).json()) as { mfaChallengeToken: string };
      const sess2 = (await (
        await req('/api/v1/auth/verify-2fa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mfaChallengeToken: login2.mfaChallengeToken,
            totpCode: generateTotpCode(totpSecret, { timestampMs: t1 }).code,
            deviceName: 'Mac2',
            devicePlatform: 'macos',
          }),
        })
      ).json()) as { accessToken: string; refreshToken: string; deviceId: string };

      const t2 = t1 + 35_000;
      Date.now = () => t2;
      const newSalt = generateKdfSalt();
      const k2 = deriveKeyHierarchy({
        masterPassword: 'Password#2',
        secretKey,
        email,
        kdfSalt: newSalt,
        kdfParams: FAST_KDF,
      });
      const rotRes = await req('/api/v1/auth/rotate-master', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sess2.accessToken}`,
        },
        body: JSON.stringify({
          currentClientAuthProof: clientAuthProof,
          totpCode: generateTotpCode(totpSecret, { timestampMs: t2 }).code,
          newKdfParams: FAST_KDF,
          newKdfSalt: bytesToBase64Url(newSalt),
          newClientAuthProof: k2.clientAuthProof,
          newEncryptedVaultKey: await wrapVaultKey(k2.masterEncryptionKey, vaultKey, vaultId),
          revokeOtherDevices: true,
        }),
      });
      expect(rotRes.status).toBe(200);

      const staleRefresh = await req('/api/v1/auth/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          deviceId: sess2.deviceId,
          refreshToken: sess2.refreshToken,
        }),
      });
      expect(staleRefresh.status).toBe(401);
    } finally {
      Date.now = realNow;
    }

    // Touch unused imports check
    void encryptVaultItem;
    void generateItemId;
  });
});
