import { z } from 'zod';

export const KdfParamsSchema = z
  .object({
    alg: z.literal('argon2id'),
    m: z.number().int().min(4096).max(262144),
    t: z.number().int().min(1).max(10),
    p: z.number().int().min(1).max(8),
  })
  .strict()
  .refine((v) => v.m >= 8 * v.p, {
    message: 'Argon2id memory m must be at least 8 * parallelism p',
  });
export type KdfParams = z.infer<typeof KdfParamsSchema>;

export const TotpAlgorithmSchema = z.enum(['SHA1', 'SHA256', 'SHA512']);
export type TotpAlgorithm = z.infer<typeof TotpAlgorithmSchema>;

export const TotpConfigSchema = z
  .object({
    secret: z.string().min(1).max(256),
    uri: z.string().max(2048).optional(),
    digits: z.union([z.literal(6), z.literal(8)]).default(6),
    period: z.number().int().min(15).max(120).default(30),
    algorithm: TotpAlgorithmSchema.default('SHA1'),
  })
  .strict();
export type TotpConfig = z.infer<typeof TotpConfigSchema>;

export const CustomFieldSchema = z
  .object({
    name: z.string().max(256),
    value: z.string().max(16384),
    hidden: z.boolean().default(false),
  })
  .strict();
export type CustomField = z.infer<typeof CustomFieldSchema>;

export const VaultItemTypeSchema = z.enum([
  'login',
  'secure_note',
  'card',
  'identity',
]);
export type VaultItemType = z.infer<typeof VaultItemTypeSchema>;

export const VaultItemPayloadSchema = z
  .object({
    type: VaultItemTypeSchema,
    title: z.string().min(1).max(512),
    username: z.string().max(1024).optional(),
    password: z.string().max(4096).optional(),
    urls: z.array(z.string().max(2048)).max(50).optional(),
    totp: TotpConfigSchema.optional(),
    notes: z.string().max(65536).optional(),
    cardNumber: z.string().max(64).optional(),
    cardExpiry: z.string().max(32).optional(),
    cardCvv: z.string().max(16).optional(),
    cardHolder: z.string().max(256).optional(),
    customFields: z.array(CustomFieldSchema).max(100).optional(),
    folder: z.string().max(256).optional(),
    tags: z.array(z.string().max(128)).max(50).optional(),
    favorite: z.boolean().optional(),
  })
  .strict();
export type VaultItemPayload = z.infer<typeof VaultItemPayloadSchema>;

/**
 * Ciphertext-only representation stored in Google Sheets.
 * Sensitive metadata (type, title, urls, username, password, totp, notes)
 * MUST remain strictly inside `ciphertext`.
 */
export const EncryptedVaultItemSchema = z
  .object({
    itemId: z.string().min(1).max(128),
    version: z.number().int().min(1).max(1_000_000_000),
    updatedAt: z.number().int().min(0),
    deleted: z.boolean(),
    ciphertext: z.string().min(1).max(524288),
  })
  .strict();
export type EncryptedVaultItem = z.infer<typeof EncryptedVaultItemSchema>;

export const DecryptedVaultItemSchema = z
  .object({
    itemId: z.string().min(1).max(128),
    version: z.number().int().min(1).max(1_000_000_000),
    updatedAt: z.number().int().min(0),
    deleted: z.boolean(),
    payload: VaultItemPayloadSchema,
  })
  .strict();
export type DecryptedVaultItem = z.infer<typeof DecryptedVaultItemSchema>;

export const VaultMetaSchema = z
  .object({
    vaultId: z.string().min(1).max(128),
    email: z.string().email().max(254),
    kdfParams: KdfParamsSchema,
    kdfSalt: z.string().min(1).max(128),
    encryptedVaultKey: z.string().min(1).max(4096),
    vaultRevision: z.number().int().min(0).max(1_000_000_000),
    updatedAt: z.number().int().min(0),
  })
  .strict();
export type VaultMeta = z.infer<typeof VaultMetaSchema>;
