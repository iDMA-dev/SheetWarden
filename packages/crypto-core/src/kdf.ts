import { argon2id } from '@noble/hashes/argon2';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import type { KdfParams } from '@hugo-pass/shared-types';
import {
  bytesToBase64Url,
  concatBytes,
  randomBytes,
  utf8ToBytes,
  wipeBytes,
} from './encoding.js';
import { normalizeSecretKey } from './secret-key.js';

export const DEFAULT_KDF_PARAMS: KdfParams = {
  alg: 'argon2id',
  m: 65536, // 64 MiB
  t: 3,
  p: 1,
};

export interface DeriveKeyHierarchyInput {
  masterPassword: string;
  secretKey: string;
  email: string;
  kdfSalt: Uint8Array;
  kdfParams: KdfParams;
}

export interface DerivedKeyHierarchy {
  masterEncryptionKey: Uint8Array;
  clientAuthProof: string;
}

export function generateKdfSalt(): Uint8Array {
  return randomBytes(32);
}

/**
 * 2-Secret Key Derivation (2SKD) inspired by 1Password & Bitwarden:
 * - Combines Argon2id(MasterPassword, HKDF(email, kdfSalt)) with HKDF(SecretKey, kdfSalt).
 * - Splits MasterKey into independent `masterEncryptionKey` (local only) and `authKey`.
 * - Hashes `authKey` with domain separation into `clientAuthProof` for server verification.
 * - Intermediate Uint8Array buffers are overwritten on a best-effort basis via `wipeBytes()`
 *   (note: JS runtimes may retain copies of immutable strings or GC-moved buffers).
 */
export function deriveKeyHierarchy(input: DeriveKeyHierarchyInput): DerivedKeyHierarchy {
  if (input.kdfParams.alg !== 'argon2id') {
    throw new Error(`Unsupported KDF algorithm: ${String(input.kdfParams.alg)}`);
  }
  const { m, t, p } = input.kdfParams;
  if (
    !Number.isInteger(m) ||
    !Number.isInteger(t) ||
    !Number.isInteger(p) ||
    m < 4096 ||
    m > 262144 ||
    t < 1 ||
    t > 10 ||
    p < 1 ||
    p > 8 ||
    m < 8 * p
  ) {
    throw new Error(
      `Invalid or out-of-bounds Argon2id KDF parameters (m=${String(m)}, t=${String(t)}, p=${String(p)})`,
    );
  }
  if (input.kdfSalt.byteLength < 16 || input.kdfSalt.byteLength > 128) {
    throw new Error('kdfSalt must be between 16 and 128 bytes');
  }

  const normalizedEmail = input.email.trim().toLowerCase();
  const normalizedPassword = input.masterPassword.normalize('NFKC');
  const normalizedSecretKey = normalizeSecretKey(input.secretKey);

  let passwordBytes: Uint8Array | undefined;
  let emailBytes: Uint8Array | undefined;
  let secretKeyBytes: Uint8Array | undefined;
  let saltInput: Uint8Array | undefined;
  let argonOut: Uint8Array | undefined;
  let skKey: Uint8Array | undefined;
  let combinedSecret: Uint8Array | undefined;
  let masterKey: Uint8Array | undefined;
  let authKey: Uint8Array | undefined;
  let authProofInput: Uint8Array | undefined;

  try {
    passwordBytes = utf8ToBytes(normalizedPassword);
    emailBytes = utf8ToBytes(normalizedEmail);
    secretKeyBytes = utf8ToBytes(normalizedSecretKey);

    saltInput = hkdf(
      sha256,
      emailBytes,
      input.kdfSalt,
      utf8ToBytes('hugo-pass:kdf-salt:v1'),
      32,
    );

    argonOut = argon2id(passwordBytes, saltInput, {
      m: input.kdfParams.m,
      t: input.kdfParams.t,
      p: input.kdfParams.p,
      dkLen: 32,
    });

    skKey = hkdf(
      sha256,
      secretKeyBytes,
      input.kdfSalt,
      utf8ToBytes('hugo-pass:secret-key:v1'),
      32,
    );

    combinedSecret = concatBytes(argonOut, skKey);
    masterKey = hkdf(
      sha256,
      combinedSecret,
      input.kdfSalt,
      utf8ToBytes('hugo-pass:master-key:v1'),
      32,
    );

    const masterEncryptionKey = hkdf(
      sha256,
      masterKey,
      input.kdfSalt,
      utf8ToBytes('hugo-pass:mek:v1'),
      32,
    );

    authKey = hkdf(
      sha256,
      masterKey,
      input.kdfSalt,
      utf8ToBytes('hugo-pass:auth:v1'),
      32,
    );

    authProofInput = concatBytes(utf8ToBytes('hugo-pass:auth-proof:v1:'), authKey);
    const clientAuthProof = bytesToBase64Url(sha256(authProofInput));

    return {
      masterEncryptionKey,
      clientAuthProof,
    };
  } finally {
    wipeBytes(
      passwordBytes,
      emailBytes,
      secretKeyBytes,
      saltInput,
      argonOut,
      skKey,
      combinedSecret,
      masterKey,
      authKey,
      authProofInput,
    );
  }
}
