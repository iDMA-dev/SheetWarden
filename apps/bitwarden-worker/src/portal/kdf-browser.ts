import { argon2idAsync } from '@noble/hashes/argon2';
import { sha256 } from '@noble/hashes/sha256';

export interface PortalKdfParams {
  kdf: number; // 0 = PBKDF2-SHA256, 1 = Argon2id
  kdfIterations: number;
  kdfMemory?: number | null; // MiB for Argon2id
  kdfParallelism?: number | null;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

/**
 * Derives Bitwarden's server-side authentication `masterPasswordHash` directly in the browser
 * for both PBKDF2-SHA256 (kdf=0) and Argon2id (kdf=1) using the vault's exact KDF parameters.
 */
export async function deriveBitwardenMasterPasswordHash(
  masterPassword: string,
  email: string,
  params: PortalKdfParams,
): Promise<string> {
  const enc = new TextEncoder();
  const normalizedEmail = email.trim().toLowerCase();
  const pwBytes = enc.encode(masterPassword);
  const emailBytes = enc.encode(normalizedEmail);

  let masterKey: Uint8Array;
  if (params.kdf === 1) {
    const iterations = Number(params.kdfIterations);
    const memoryMiB = Number(params.kdfMemory);
    const parallelism = Number(params.kdfParallelism);
    if (
      !Number.isInteger(iterations) ||
      iterations < 1 ||
      iterations > 20 ||
      !Number.isInteger(memoryMiB) ||
      memoryMiB < 16 ||
      memoryMiB > 1024 ||
      !Number.isInteger(parallelism) ||
      parallelism < 1 ||
      parallelism > 16
    ) {
      throw new Error('Invalid Argon2id KDF parameters returned by vault.');
    }
    const saltHash = sha256(emailBytes);
    masterKey = await argon2idAsync(pwBytes, saltHash, {
      t: iterations,
      m: memoryMiB * 1024,
      p: parallelism,
      dkLen: 32,
    });
  } else {
    const iterations = Number(params.kdfIterations);
    if (
      !Number.isInteger(iterations) ||
      iterations < 100_000 ||
      iterations > 2_000_000
    ) {
      throw new Error('Invalid PBKDF2 KDF parameters returned by vault.');
    }
    const pwKey = await crypto.subtle.importKey(
      'raw',
      pwBytes,
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const masterKeyBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: emailBytes,
        iterations,
        hash: 'SHA-256',
      },
      pwKey,
      256,
    );
    masterKey = new Uint8Array(masterKeyBits);
  }

  try {
    const wrappedKey = await crypto.subtle.importKey(
      'raw',
      masterKey.buffer.slice(
        masterKey.byteOffset,
        masterKey.byteOffset + masterKey.byteLength,
      ) as ArrayBuffer,
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const hashBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: pwBytes,
        iterations: 1,
        hash: 'SHA-256',
      },
      wrappedKey,
      256,
    );
    return bytesToBase64(new Uint8Array(hashBits));
  } finally {
    masterKey.fill(0);
  }
}

(
  globalThis as unknown as {
    __sheetwardenDeriveBitwardenHash?: typeof deriveBitwardenMasterPasswordHash;
  }
).__sheetwardenDeriveBitwardenHash = deriveBitwardenMasterPasswordHash;
