import { describe, expect, it } from 'vitest';
import { bytesToBase64, generateTotpCode, randomBytes } from '@hugo-pass/crypto-core';
import { HugoPassClient } from '@hugo-pass/vault-client';
import {
  MemoryKVStore,
  MemoryStorageAdapter,
  createApp,
  type WorkerEnv,
} from '../../../apps/worker/src/index.js';

const FAST_KDF = { alg: 'argon2id' as const, m: 4096, t: 2, p: 1 };

describe('End-to-End Zero-Knowledge Vault Flow', () => {
  it('keeps zero plaintext in storage, verifies built-in 2FA TOTP, detects tampering, and survives Master Password rotation', async () => {
    const serverEncKey = bytesToBase64(randomBytes(32));
    const storage = new MemoryStorageAdapter(serverEncKey);
    const kv = new MemoryKVStore();
    const env: WorkerEnv = {
      HUGO_PASS_KV: kv,
      SETUP_TOKEN: 'e2e-setup-token-999999',
      JWT_SECRET: 'e2e-jwt-secret-must-be-32-bytes-minimum',
      SERVER_ENC_KEY: serverEncKey,
    };

    const app = createApp({
      storageFactory: () => storage,
      kvFactory: () => kv,
    });

    const appFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url);
      const headers = new Headers(init?.headers);
      headers.set('CF-Connecting-IP', '203.0.113.42');
      return app.request(
        `${parsed.pathname}${parsed.search}`,
        { ...init, headers },
        env,
      );
    };

    const client = new HugoPassClient({
      baseUrl: 'https://vault.hugo.local',
      fetchImpl: appFetch,
    });

    const email = 'hugo.nguyen@example.com';
    const masterPassword = 'SuperSecretMasterPass#2026';

    // 1. Setup Vault
    const kit = await client.initializeVault({
      setupToken: 'e2e-setup-token-999999',
      email,
      masterPassword,
      kdfParams: FAST_KDF,
    });
    expect(kit.secretKey).toMatch(/^HP1-/);
    expect(kit.recoveryCodes).toHaveLength(10);

    // 2. Login + 2FA
    const t0 = Date.now();
    const loginTotp = generateTotpCode(kit.totpSecret, { timestampMs: t0 });
    await client.loginAndUnlock({
      email,
      masterPassword,
      secretKey: kit.secretKey,
      totpCode: loginTotp.code,
      deviceName: 'MacBook Pro M3',
      devicePlatform: 'macos',
    });
    expect(client.isUnlocked()).toBe(true);

    // 3. Save login items (including a built-in 2FA TOTP secret for GitHub)
    const githubTotpSecret = 'JBSWY3DPEHPK3PXP';
    const created1 = await client.saveItem({
      type: 'login',
      title: 'GitHub Production',
      username: 'hugo-admin',
      password: 'ghp_ultra_secret_password_987',
      urls: ['https://github.com/login'],
      totp: {
        secret: githubTotpSecret,
        digits: 6,
        period: 30,
        algorithm: 'SHA1',
      },
      notes: 'Critical production repo',
    });

    const created2 = await client.saveItem({
      type: 'login',
      title: 'Vietcombank',
      username: '0901234567',
      password: 'vcb_bank_secret_pin',
      urls: ['https://vcbdigibank.vietcombank.com.vn'],
    });

    // Generate live 2FA code for the saved GitHub item
    const itemOtp = client.getItemTotpCode(created1);
    expect(itemOtp?.code).toMatch(/^\d{6}$/);

    // 4. ZERO-KNOWLEDGE ASSERTION: Inspect raw storage (simulating leaked Google Sheet)
    const rawDump = JSON.stringify({
      meta: storage.rawMeta,
      authRecord: storage.rawAuthRecord,
      items: Array.from(storage.items.values()),
      auditLogs: storage.auditLogs,
    });
    const forbiddenPlaintext = [
      masterPassword,
      kit.secretKey,
      kit.totpSecret,
      'GitHub Production',
      'hugo-admin',
      'ghp_ultra_secret_password_987',
      'github.com',
      githubTotpSecret,
      'Critical production repo',
      'Vietcombank',
      'vcb_bank_secret_pin',
    ];
    for (const secret of forbiddenPlaintext) {
      expect(rawDump).not.toContain(secret);
    }

    // 5. Update item, sync from a fresh second client, and verify
    await client.saveItem(
      {
        ...created1.payload,
        password: 'ghp_rotated_password_2026',
      },
      created1,
    );

    const client2 = new HugoPassClient({
      baseUrl: 'https://vault.hugo.local',
      fetchImpl: appFetch,
    });
    // Advance timestamp past current 30s TOTP window so anti-replay accepts fresh code
    const tNext = t0 + 31_000;
    const realDateNow = Date.now;
    Date.now = () => tNext;
    try {
      const nextTotp = generateTotpCode(kit.totpSecret, { timestampMs: tNext });
      await client2.loginAndUnlock({
        email,
        masterPassword,
        secretKey: kit.secretKey,
        totpCode: nextTotp.code,
        deviceName: 'Chrome on Windows',
        devicePlatform: 'chrome-extension',
      });

      const items = await client2.syncPull();
      expect(items).toHaveLength(2);
      const gh = items.find((i) => i.itemId === created1.itemId);
      expect(gh?.version).toBe(2);
      expect(gh?.payload.password).toBe('ghp_rotated_password_2026');

      // 6. Rotate Master Password on client2 & revoke client1
      const tRot = tNext + 31_000;
      Date.now = () => tRot;
      const rotTotp = generateTotpCode(kit.totpSecret, { timestampMs: tRot });
      const newMasterPassword = 'BrandNewMasterPassword!2027';
      const rotRes = await client2.rotateMasterPassword({
        email,
        currentPassword: masterPassword,
        currentSecretKey: kit.secretKey,
        newPassword: newMasterPassword,
        totpCode: rotTotp.code,
        revokeOtherDevices: true,
      });
      expect(rotRes.revokedDevices).toBe(1);

      // Client1 is now revoked and cannot pull
      await expect(client.syncPull()).rejects.toThrow();

      // Re-login with NEW master password and decrypt existing items seamlessly
      const tRelogin = tRot + 31_000;
      Date.now = () => tRelogin;
      const reloginTotp = generateTotpCode(kit.totpSecret, { timestampMs: tRelogin });
      const client3 = new HugoPassClient({
        baseUrl: 'https://vault.hugo.local',
        fetchImpl: appFetch,
      });
      await client3.loginAndUnlock({
        email,
        masterPassword: newMasterPassword,
        secretKey: kit.secretKey,
        totpCode: reloginTotp.code,
        deviceName: 'Windows Desktop',
        devicePlatform: 'windows',
      });
      const afterRotationItems = await client3.syncPull();
      expect(afterRotationItems).toHaveLength(2);
      expect(
        afterRotationItems.find((i) => i.itemId === created2.itemId)?.payload.password,
      ).toBe('vcb_bank_secret_pin');

      // 7. Tampering check: swap ciphertext between rows in storage -> server checkpoint catches first, and without KV checkpoint client GCM AAD catches it!
      const raw1 = storage.items.get(created1.itemId)!;
      const raw2 = storage.items.get(created2.itemId)!;
      storage.items.set(created2.itemId, { ...raw2, ciphertext: raw1.ciphertext });
      await expect(client3.syncPull()).rejects.toThrow(/Vault rollback detected/);

      await kv.delete(`vault:checkpoint:${kit.vaultId}`);
      await expect(client3.syncPull()).rejects.toThrow(/Decryption failed/);
    } finally {
      Date.now = realDateNow;
    }
  });
});
