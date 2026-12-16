import { describe, expect, it } from 'vitest';
import {
  DEFAULT_KDF_PARAMS,
  buildOtpAuthUri,
  bytesToBase32,
  decryptAesGcm,
  decryptVaultItem,
  deriveKeyHierarchy,
  encryptAesGcm,
  encryptVaultItem,
  extractRegistrableDomain,
  generateItemId,
  generateKdfSalt,
  generatePassphrase,
  generatePassword,
  generateRecoveryCodes,
  generateSecretKey,
  generateTotpCode,
  generateTotpSecret,
  generateVaultId,
  generateVaultKey,
  hashRecoveryCode,
  matchVaultUrls,
  normalizeSecretKey,
  parseOtpAuthUri,
  unwrapVaultKey,
  utf8ToBytes,
  validateSecretKey,
  verifyTotpCode,
  wrapVaultKey,
} from '@hugo-pass/crypto-core';

const TEST_KDF = { alg: 'argon2id' as const, m: 4096, t: 2, p: 1 };

describe('Secret Key', () => {
  it('generates, normalizes, and validates HP1 secret keys', () => {
    const sk = generateSecretKey();
    expect(sk).toMatch(/^HP1(-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{6}){5}$/);
    expect(validateSecretKey(sk)).toBe(true);

    const messy = sk.toLowerCase().replace(/-/g, ' ');
    expect(normalizeSecretKey(messy)).toBe(sk);

    expect(validateSecretKey('HP1-000000-000000-000000-000000-000000')).toBe(false);
    expect(validateSecretKey('HP2-AAAAAA-AAAAAA-AAAAAA-AAAAAA-AAAAAA')).toBe(false);
    expect(validateSecretKey('HP1-SHORT')).toBe(false);
  });
});

describe('2SKD Key Derivation', () => {
  it('derives deterministic keys and changes output if any input changes', () => {
    const salt = generateKdfSalt();
    const secretKey = generateSecretKey();
    const baseInput = {
      masterPassword: 'Correct-Horse-Battery-Staple!',
      secretKey,
      email: 'Hugo@Example.com ',
      kdfSalt: salt,
      kdfParams: TEST_KDF,
    };

    const a = deriveKeyHierarchy(baseInput);
    const b = deriveKeyHierarchy({
      ...baseInput,
      email: 'hugo@example.com',
      secretKey: secretKey.toLowerCase(),
    });
    expect(a.clientAuthProof).toBe(b.clientAuthProof);
    expect(a.masterEncryptionKey).toEqual(b.masterEncryptionKey);

    const diffPass = deriveKeyHierarchy({ ...baseInput, masterPassword: 'Other-Password!' });
    expect(diffPass.clientAuthProof).not.toBe(a.clientAuthProof);
    expect(diffPass.masterEncryptionKey).not.toEqual(a.masterEncryptionKey);

    const diffSk = deriveKeyHierarchy({ ...baseInput, secretKey: generateSecretKey() });
    expect(diffSk.clientAuthProof).not.toBe(a.clientAuthProof);

    const diffEmail = deriveKeyHierarchy({ ...baseInput, email: 'attacker@example.com' });
    expect(diffEmail.clientAuthProof).not.toBe(a.clientAuthProof);
  });

  it('works with production Argon2id parameters (64 MiB, 3 iterations)', () => {
    const salt = generateKdfSalt();
    const res = deriveKeyHierarchy({
      masterPassword: 'Hugo-Master-Password-2026!',
      secretKey: generateSecretKey(),
      email: 'hugo@example.com',
      kdfSalt: salt,
      kdfParams: DEFAULT_KDF_PARAMS,
    });
    expect(res.masterEncryptionKey.byteLength).toBe(32);
    expect(res.clientAuthProof.length).toBeGreaterThan(30);
  });
});

describe('AES-256-GCM & Envelope Encryption', () => {
  it('detects ciphertext tampering, row-swap attacks, and version rollback via AAD', async () => {
    const key = generateVaultKey();
    const aad = 'hugo-pass:item:v1:vlt_1:itm_1:1';
    const encoded = await encryptAesGcm(key, utf8ToBytes('super-secret'), aad);

    const decrypted = await decryptAesGcm(key, encoded, aad);
    expect(new TextDecoder().decode(decrypted)).toBe('super-secret');

    // Tamper a non-padding base64url character inside the ciphertext/tag
    const tamperIdx = encoded.length - 2;
    const tampered =
      encoded.slice(0, tamperIdx) +
      (encoded[tamperIdx] === 'A' ? 'B' : 'A') +
      encoded.slice(tamperIdx + 1);
    await expect(decryptAesGcm(key, tampered, aad)).rejects.toThrow();

    // Row-swap attack (valid ciphertext from itm_1 moved into itm_2)
    await expect(
      decryptAesGcm(key, encoded, 'hugo-pass:item:v1:vlt_1:itm_2:1'),
    ).rejects.toThrow();

    // Version rollback attack
    await expect(
      decryptAesGcm(key, encoded, 'hugo-pass:item:v1:vlt_1:itm_1:2'),
    ).rejects.toThrow();
  });

  it('rotates Master Password without re-encrypting vault items', async () => {
    const vaultId = generateVaultId();
    const itemId = generateItemId();
    const salt1 = generateKdfSalt();
    const sk = generateSecretKey();

    const k1 = deriveKeyHierarchy({
      masterPassword: 'OldPassword#2026',
      secretKey: sk,
      email: 'hugo@example.com',
      kdfSalt: salt1,
      kdfParams: TEST_KDF,
    });

    const vaultKey = generateVaultKey();
    const wrappedV1 = await wrapVaultKey(k1.masterEncryptionKey, vaultKey, vaultId);
    const ciphertext = await encryptVaultItem(vaultKey, vaultId, itemId, 1, {
      type: 'login',
      title: 'GitHub',
      username: 'hugo',
      password: 'ghp_very_secret_password',
      urls: ['https://github.com/login'],
    });

    // Rotate master password using a new salt & password
    const unwrapped = await unwrapVaultKey(k1.masterEncryptionKey, wrappedV1, vaultId);
    const salt2 = generateKdfSalt();
    const k2 = deriveKeyHierarchy({
      masterPassword: 'NewStrongerPassword#2027',
      secretKey: sk,
      email: 'hugo@example.com',
      kdfSalt: salt2,
      kdfParams: TEST_KDF,
    });
    const wrappedV2 = await wrapVaultKey(k2.masterEncryptionKey, unwrapped, vaultId);

    // Old MEK cannot unwrap wrappedV2
    await expect(unwrapVaultKey(k1.masterEncryptionKey, wrappedV2, vaultId)).rejects.toThrow();

    // New MEK unwraps and decrypts existing item ciphertext untouched
    const recoveredVaultKey = await unwrapVaultKey(k2.masterEncryptionKey, wrappedV2, vaultId);
    const item = await decryptVaultItem(recoveredVaultKey, vaultId, itemId, 1, ciphertext);
    expect(item.password).toBe('ghp_very_secret_password');
    expect(item.title).toBe('GitHub');
  });
});

describe('TOTP (RFC 6238) & Recovery Codes', () => {
  // Official RFC 6238 Appendix B test vector seed: ASCII "12345678901234567890"
  const rfcSha1Secret = bytesToBase32(utf8ToBytes('12345678901234567890'));
  // SHA256 uses 32-byte seed: "12345678901234567890123456789012"
  const rfcSha256Secret = bytesToBase32(
    utf8ToBytes('12345678901234567890123456789012'),
  );

  it('matches official RFC 6238 test vectors', () => {
    const t59Sha1 = generateTotpCode(rfcSha1Secret, {
      timestampMs: 59 * 1000,
      digits: 8,
      algorithm: 'SHA1',
      period: 30,
    });
    expect(t59Sha1.code).toBe('94287082');

    const t59Sha256 = generateTotpCode(rfcSha256Secret, {
      timestampMs: 59 * 1000,
      digits: 8,
      algorithm: 'SHA256',
      period: 30,
    });
    expect(t59Sha256.code).toBe('46119246');

    const t1111111109Sha1 = generateTotpCode(rfcSha1Secret, {
      timestampMs: 1111111109 * 1000,
      digits: 8,
      algorithm: 'SHA1',
      period: 30,
    });
    expect(t1111111109Sha1.code).toBe('07081804');
  });

  it('verifies TOTP within window and rejects invalid codes', () => {
    const secret = generateTotpSecret();
    const now = 1_734_160_000_000;
    const { code, counter } = generateTotpCode(secret, { timestampMs: now });

    const ok = verifyTotpCode(secret, code, { timestampMs: now + 25_000, window: 1 });
    expect(ok.valid).toBe(true);
    expect(ok.matchedCounter).toBe(counter);

    const expired = verifyTotpCode(secret, code, { timestampMs: now + 120_000, window: 1 });
    expect(expired.valid).toBe(false);
  });

  it('builds and parses otpauth:// URIs', () => {
    const secret = generateTotpSecret();
    const uri = buildOtpAuthUri({
      issuer: 'HugoPass',
      accountName: 'hugo@example.com',
      secret,
      digits: 6,
      period: 30,
      algorithm: 'SHA256',
    });
    const parsed = parseOtpAuthUri(uri);
    expect(parsed.issuer).toBe('HugoPass');
    expect(parsed.accountName).toBe('hugo@example.com');
    expect(parsed.secret).toBe(secret);
    expect(parsed.algorithm).toBe('SHA256');
  });

  it('generates and hashes recovery codes consistently', () => {
    const codes = generateRecoveryCodes(10);
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    const h1 = hashRecoveryCode(codes[0]!, 'vlt_test');
    const h2 = hashRecoveryCode(codes[0]!.toLowerCase().replace(/-/g, ''), 'vlt_test');
    expect(h1).toBe(h2);
  });
});

describe('Password & Passphrase Generator', () => {
  it('generates passwords meeting all character class requirements', () => {
    const pw = generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
    });
    expect(pw).toHaveLength(24);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[0-9]/.test(pw)).toBe(true);
    expect(/[^A-Za-z0-9]/.test(pw)).toBe(true);
  });

  it('generates multi-word passphrases', () => {
    const phrase = generatePassphrase({ wordCount: 6, separator: '-' });
    expect(phrase.split('-')).toHaveLength(6);
  });
});

describe('Anti-Phishing Domain Matching', () => {
  it('matches exact and valid subdomains while blocking phishing and plain HTTP', () => {
    expect(matchVaultUrls('https://github.com/login', ['https://github.com'])).toBe('exact');
    expect(matchVaultUrls('https://gist.github.com', ['https://github.com'])).toBe('subdomain');

    // Phishing traps
    expect(matchVaultUrls('https://github.com.evil.com/login', ['https://github.com'])).toBe('none');
    expect(matchVaultUrls('https://github.com@evil.com/login', ['https://github.com'])).toBe('none');
    expect(matchVaultUrls('https://mygithub.com/login', ['https://github.com'])).toBe('none');

    // Insecure HTTP blocked, localhost allowed
    expect(matchVaultUrls('http://github.com/login', ['https://github.com'])).toBe('none');
    expect(matchVaultUrls('http://localhost:3000/login', ['http://localhost:3000'])).toBe('exact');

    // Multi-label public suffix protection (.co.uk / .com.vn)
    const vn = extractRegistrableDomain('https://mail.fpt.com.vn');
    expect(vn?.registrableDomain).toBe('fpt.com.vn');
    expect(matchVaultUrls('https://evil.com.vn', ['https://fpt.com.vn'])).toBe('none');
  });
});
