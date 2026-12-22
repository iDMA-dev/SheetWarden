#!/usr/bin/env node
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { Writable } from 'node:stream';
import { argon2idAsync } from '@noble/hashes/argon2';
import { sha256 } from '@noble/hashes/sha256';

const encoder = new TextEncoder();

function utf8ToBytes(str) {
  return encoder.encode(str);
}

function bytesToBase64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function buildOtpAuthUri({ issuer, accountName, secret, algorithm = 'SHA1', digits = 6, period = 30 }) {
  const cleanSecret = String(secret).toUpperCase().replace(/[\s=-]+/g, '');
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
  const query = new URLSearchParams({
    secret: cleanSecret,
    issuer,
    algorithm,
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}

function assertSafeServerUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  if (parsed.protocol !== 'https:' && !(isLocal && parsed.protocol === 'http:')) {
    throw new Error('Server URL must use https:// (http:// only allowed for localhost/127.0.0.1).');
  }
  return parsed.origin;
}

function assertSafeKdfParams(kdfParams) {
  if (kdfParams.kdf === 1) {
    const m = Number(kdfParams.kdfMemory);
    const t = Number(kdfParams.kdfIterations);
    const p = Number(kdfParams.kdfParallelism);
    if (
      !Number.isInteger(m) || m < 16 || m > 1024 ||
      !Number.isInteger(t) || t < 1 || t > 20 ||
      !Number.isInteger(p) || p < 1 || p > 16
    ) {
      throw new Error('Server returned invalid Argon2id KDF parameters.');
    }
    return { kdf: 1, m, t, p };
  }
  const iterations = Number(kdfParams.kdfIterations ?? 600_000);
  if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 2_000_000) {
    throw new Error('Server returned invalid PBKDF2 iteration count.');
  }
  return { kdf: 0, iterations };
}

async function promptHidden(promptText) {
  if (!input.isTTY || !output.isTTY) {
    const rl = readline.createInterface({ input, output });
    try {
      return await rl.question(promptText);
    } finally {
      rl.close();
    }
  }
  const mutedStdout = new Writable({
    write(_chunk, _encoding, callback) {
      callback();
    },
  });
  output.write(promptText);
  const rl = readline.createInterface({ input, output: mutedStdout, terminal: true });
  try {
    const value = await rl.question('');
    output.write('\n');
    return value;
  } finally {
    rl.close();
  }
}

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
  const safe = assertSafeKdfParams(kdfParams);
  const pwBytes = utf8ToBytes(password);
  const emailBytes = utf8ToBytes(email.trim().toLowerCase());
  let masterKey;
  try {
    if (safe.kdf === 1) {
      const salt = sha256(emailBytes);
      masterKey = await argon2idAsync(pwBytes, salt, {
        m: safe.m * 1024,
        t: safe.t,
        p: safe.p,
        dkLen: 32,
      });
    } else {
      masterKey = await pbkdf2(pwBytes, emailBytes, safe.iterations);
    }
    const hashBytes = await pbkdf2(masterKey, pwBytes, 1);
    return bytesToBase64(hashBytes);
  } finally {
    masterKey?.fill(0);
    pwBytes.fill(0);
    emailBytes.fill(0);
  }
}

async function main() {
  const rl = readline.createInterface({ input, output });
  let serverUrl;
  let email;
  try {
    console.log('\n=== Hugo Password Manager — 2FA TOTP Setup ===\n');
    const rawUrl = (
      await rl.question('1. URL Cloudflare Worker (e.g., https://pass.example.com): ')
    )
      .trim()
      .replace(/\/+$/, '');
    serverUrl = assertSafeServerUrl(rawUrl);
    email = (await rl.question('2. Email đăng ký Bitwarden: ')).trim().toLowerCase();
  } finally {
    rl.close();
  }

  const password = await promptHidden('3. Master Password (ẩn khi nhập, chỉ gửi hash chuẩn Bitwarden): ');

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

  const rl2 = readline.createInterface({ input, output });
  let totpCode;
  try {
    totpCode = (await rl2.question('4. Nhập mã 6 số đang hiển thị trên app Authenticator: ')).trim();
  } finally {
    rl2.close();
  }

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
}

main().catch((err) => {
  console.error('\n❌ Lỗi:', err.message);
  process.exit(1);
});
