import { VaultItemPayloadSchema, type VaultItemPayload } from '@hugo-pass/shared-types';
import { decryptAesGcm, encryptAesGcm } from './cipher.js';
import {
  bytesToBase64Url,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  wipeBytes,
} from './encoding.js';

export function generateVaultKey(): Uint8Array {
  return randomBytes(32);
}

export function generateVaultId(): string {
  return `vlt_${bytesToBase64Url(randomBytes(16))}`;
}

export function generateItemId(): string {
  return `itm_${bytesToBase64Url(randomBytes(16))}`;
}

export function buildVaultKeyAad(vaultId: string): string {
  if (!vaultId) throw new Error('vaultId is required');
  return `hugo-pass:vault-key:v1:${vaultId}`;
}

export function buildItemAad(vaultId: string, itemId: string, version: number): string {
  if (!vaultId || !itemId || !Number.isInteger(version) || version < 1) {
    throw new Error('Valid vaultId, itemId, and positive integer version are required for AAD');
  }
  return `hugo-pass:item:v1:${vaultId}:${itemId}:${version}`;
}

export async function wrapVaultKey(
  masterEncryptionKey: Uint8Array,
  vaultKey: Uint8Array,
  vaultId: string,
): Promise<string> {
  if (vaultKey.byteLength !== 32) {
    throw new Error('vaultKey must be 32 bytes');
  }
  return encryptAesGcm(masterEncryptionKey, vaultKey, buildVaultKeyAad(vaultId));
}

export async function unwrapVaultKey(
  masterEncryptionKey: Uint8Array,
  encryptedVaultKey: string,
  vaultId: string,
): Promise<Uint8Array> {
  const vaultKey = await decryptAesGcm(
    masterEncryptionKey,
    encryptedVaultKey,
    buildVaultKeyAad(vaultId),
  );
  if (vaultKey.byteLength !== 32) {
    wipeBytes(vaultKey);
    throw new Error('Unwrapped vaultKey has invalid length');
  }
  return vaultKey;
}

export async function encryptVaultItem(
  vaultKey: Uint8Array,
  vaultId: string,
  itemId: string,
  version: number,
  payload: VaultItemPayload,
): Promise<string> {
  const validated = VaultItemPayloadSchema.parse(payload);
  const plaintext = utf8ToBytes(JSON.stringify(validated));
  try {
    return await encryptAesGcm(
      vaultKey,
      plaintext,
      buildItemAad(vaultId, itemId, version),
    );
  } finally {
    wipeBytes(plaintext);
  }
}

export async function decryptVaultItem(
  vaultKey: Uint8Array,
  vaultId: string,
  itemId: string,
  version: number,
  ciphertext: string,
): Promise<VaultItemPayload> {
  const plaintext = await decryptAesGcm(
    vaultKey,
    ciphertext,
    buildItemAad(vaultId, itemId, version),
  );
  try {
    const parsed: unknown = JSON.parse(bytesToUtf8(plaintext));
    return VaultItemPayloadSchema.parse(parsed);
  } finally {
    wipeBytes(plaintext);
  }
}
