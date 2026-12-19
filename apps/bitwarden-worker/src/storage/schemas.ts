import { z } from 'zod';
import { safeJsonParse } from '../security/body-limit.js';

export const BwUserRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    email: z.string().email().max(254),
    name: z.string().max(256).nullable(),
    masterPasswordSalt: z.string().min(8).max(256),
    masterPasswordHash: z.string().min(16).max(512),
    masterPasswordHint: z.string().max(500).nullable(),
    key: z.string().min(1).max(8192),
    keyId: z.string().max(128).nullable().optional(),
    publicKey: z.string().max(16384).nullable(),
    privateKey: z.string().max(32768).nullable(),
    signedPublicKey: z.string().max(32768).nullable().optional(),
    signatureKeyPair: z
      .object({
        signatureAlgorithm: z.string().max(64).optional(),
        wrappedSigningKey: z.string().max(32768),
        verifyingKey: z.string().max(16384),
      })
      .nullable()
      .optional(),
    securityState: z
      .object({
        securityState: z.string().max(4096),
        securityVersion: z.number().int().min(0).max(1000),
      })
      .nullable()
      .optional(),
    kdf: z.number().int().min(0).max(1),
    kdfIterations: z.number().int().min(1).max(2_000_000),
    kdfMemory: z.number().int().min(1).max(1024).nullable(),
    kdfParallelism: z.number().int().min(1).max(16).nullable(),
    securityStamp: z.string().min(1).max(128),
    authGeneration: z.number().int().min(1).max(1_000_000_000).optional(),
    revisionDate: z.number().int().min(0),
    twoFactorEnabled: z.boolean(),
    encryptedTotpSecret: z.string().max(4096).optional(),
    pendingEncryptedTotpSecret: z.string().max(4096).optional(),
    recoveryCodeHash: z.string().max(512).optional(),
    createdAt: z.string().min(1).max(64),
    updatedAt: z.string().min(1).max(64),
  })
  .strict();

export const BwFolderRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    userId: z.string().min(1).max(128),
    name: z.string().min(1).max(8192),
    revisionDate: z.string().min(1).max(64),
  })
  .strict();

export const BwCipherRecordSchema = z
  .object({
    id: z.string().min(1).max(128),
    userId: z.string().min(1).max(128),
    type: z.number().int().min(1).max(5),
    folderId: z.string().max(128).nullable(),
    organizationId: z.null(),
    name: z.string().max(32768).nullable(),
    notes: z.string().max(65536).nullable(),
    key: z.string().max(8192).nullable().optional(),
    fields: z.array(z.record(z.string(), z.unknown())).max(100).nullable(),
    login: z.record(z.string(), z.unknown()).nullable(),
    secureNote: z.record(z.string(), z.unknown()).nullable(),
    card: z.record(z.string(), z.unknown()).nullable(),
    identity: z.record(z.string(), z.unknown()).nullable(),
    sshKey: z.record(z.string(), z.unknown()).nullable().optional(),
    favorite: z.boolean(),
    reprompt: z.number().int().min(0).max(5),
    passwordHistory: z.array(z.record(z.string(), z.unknown())).max(50).nullable(),
    creationDate: z.string().min(1).max(64),
    revisionDate: z.string().min(1).max(64),
    deletedDate: z.string().max(64).nullable(),
  })
  .strict();

export function parseValidatedRecord<T>(
  rawJson: string,
  schema: z.ZodType<T>,
  expectedId?: string,
): T {
  const parsedJson = safeJsonParse(rawJson);
  const res = schema.safeParse(parsedJson);
  if (!res.success) {
    throw new Error(`Record schema validation failed: ${res.error.issues[0]?.message ?? 'invalid'}`);
  }
  if (
    expectedId !== undefined &&
    res.data &&
    typeof res.data === 'object' &&
    'id' in res.data &&
    (res.data as { id: string }).id !== expectedId
  ) {
    throw new Error(`Record ID mismatch: expected '${expectedId}', got '${(res.data as { id: string }).id}'`);
  }
  return res.data;
}
