#!/usr/bin/env node
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { argon2id } from '@noble/hashes/argon2';
import { sha256 } from '@noble/hashes/sha256';
import {
  buildOtpAuthUri,
  bytesToBase64,
  utf8ToBytes,
} from '../../../packages/crypto-core/src/index.ts';

async function pbkdf2(passwordBytes, saltBytes, iterations) {
  const key = await crypto.subtle.importKey('raw', passwordBytes, 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
    key,
    256,
  );
  return new Uint8Array(bits);
}

async function computeBitwardenAuthHash(password, email, kdfParams) {
  const pwBytes = utf8ToBytes(password);
  const emailBytes = utf8ToBytes(email.trim().toLowerCase());
  let masterKey;

  if (kdfParams.kdf === 1) {
    const salt = sha256(emailBytes);
    masterKey = argon2id(pwBytes, salt, {
      m: (kdfParams.kdfMemory ?? 64) * 1024,
      t: kdfParams.kdfIterations ?? 3,
      p: kdfParams.kdfParallelism ?? 4,
      dkLen: 32,
    });
  } else {
    masterKey = await pbkdf2(pwBytes, emailBytes, kdfParams.kdfIterations ?? 600000);
  }

  const hashBytes = await pbkdf2(masterKey, pwBytes, 1);
  return bytesToBase64(hashBytes);
}

async function main() {
  const rl = readline.createInterface({ input, output });
  try {
    console.log('\n=== Hugo Password Manager — 2FA TOTP Setup ===\n');
    const serverUrl = (
      await rl.question('1. URL Cloudflare Worker (e.g., https://sheetwarden.<your-subdomain>.workers.dev): ')
    )
      .trim()
      .replace(/\/+$/, '');
    const email = (await rl.question('2. Email đăng ký Bitwarden: ')).trim().toLowerCase();
    const password = await rl.question('3. Master Password (sẽ gửi bản hash chuẩn Bitwarden): ');

    const preloginRes = await fetch(`${serverUrl}/identity/accounts/prelogin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    if (!preloginRes.ok) {
      throw new Error(`Prelogin failed (${preloginRes.status}): ${await preloginRes.text()}`);
    }
    const kdfParams = await preloginRes.json();
    const masterPasswordHash = await computeBitwardenAuthHash(password, email, kdfParams);

    const tokenRes = await fetch(`${serverUrl}/identity/connect/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: email,
        password: masterPasswordHash,
        scope: 'api offline_access',
        client_id: 'cli',
        deviceType: '14',
        deviceIdentifier: crypto.randomUUID(),
        deviceName: 'Hugo-2FA-Setup-CLI',
      }).toString(),
    });
    const tokenData = await tokenRes.json();
    if (!tokenRes.ok) {
      throw new Error(`Login failed (${tokenRes.status}): ${JSON.stringify(tokenData)}`);
    }

    const getAuthRes = await fetch(`${serverUrl}/api/two-factor/get-authenticator`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokenData.access_token}`,
      },
      body: JSON.stringify({ masterPasswordHash }),
    });
    const authData = await getAuthRes.json();
    if (!getAuthRes.ok) {
      throw new Error(`get-authenticator failed: ${JSON.stringify(authData)}`);
    }

    const otpUri = buildOtpAuthUri({
      issuer: 'Hugo Password Manager',
      accountName: email,
      secret: authData.key,
    });

    console.log('\n--- NHẬP SECRET SAU VÀO GOOGLE AUTHENTICATOR / AUTHY / APPLE PASSWORDS ---');
    console.log(`Secret (Base32): ${authData.key}`);
    console.log(`otpauth URI:     ${otpUri}\n`);

    const totpCode = (await rl.question('4. Nhập mã 6 số đang hiển thị trên app Authenticator: ')).trim();

    const enableRes = await fetch(`${serverUrl}/api/two-factor/authenticator`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokenData.access_token}`,
      },
      body: JSON.stringify({
        masterPasswordHash,
        key: authData.key,
        token: totpCode,
      }),
    });
    const enableData = await enableRes.json();
    if (!enableRes.ok) {
      throw new Error(`Kích hoạt 2FA thất bại: ${JSON.stringify(enableData)}`);
    }

    console.log('\n✅ ĐÃ BẬT 2FA THÀNH CÔNG!');
    console.log(`🔑 Recovery Code (lưu lại phòng mất điện thoại): ${enableData.recoveryCode}\n`);
  } finally {
    rl.close();
  }
}

main().catch((err) => {
  console.error('\n❌ Lỗi:', err.message);
  process.exit(1);
});
