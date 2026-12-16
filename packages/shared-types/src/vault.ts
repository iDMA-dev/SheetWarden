import { z } from 'zod';

export const KdfParamsSchema = z.object({
  alg: z.literal('argon2id'),
  m: z.number().int().min(1024),
  t: z.number().int().min(1),
  p: z.number().int().min(1),
});
export type KdfParams = z.infer<typeof KdfParamsSchema>;

export const TotpAlgorithmSchema = z.enum(['SHA1', 'SHA256', 'SHA512']);
export type TotpAlgorithm = z.infer<typeof TotpAlgorithmSchema>;

export const TotpConfigSchema = z.object({
  secret: z.string().min(1),
  uri: z.string().optional(),
  digits: z.union([z.literal(6), z.literal(8)]).default(6),
  period: z.number().int().min(15).max(120).default(30),
  algorithm: TotpAlgorithmSchema.default('SHA1'),
});
export type TotpConfig = z.infer<typeof TotpConfigSchema>;

export const CustomFieldSchema = z.object({
  name: z.string(),
  value: z.string(),
  hidden: z.boolean().default(false),
});
export type CustomField = z.infer<typeof CustomFieldSchema>;

export const VaultItemTypeSchema = z.enum([
  'login',
  'secure_note',
  'card',
  'identity',
]);
export type VaultItemType = z.infer<typeof VaultItemTypeSchema>;

export const VaultItemPayloadSchema = z.object({
  type: VaultItemTypeSchema,
  title: z.string().min(1),
  username: z.string().optional(),
  password: z.string().optional(),
  urls: z.array(z.string()).optional(),
  totp: TotpConfigSchema.optional(),
  notes: z.string().optional(),
  cardNumber: z.string().optional(),
  cardExpiry: z.string().optional(),
  cardCvv: z.string().optional(),
  cardHolder: z.string().optional(),
  customFields: z.array(CustomFieldSchema).optional(),
  folder: z.string().optional(),
  tags: z.array(z.string()).optional(),
  favorite: z.boolean().optional(),
});
export type VaultItemPayload = z.infer<typeof VaultItemPayloadSchema>;

/**
 * Ciphertext-only representation stored in Google Sheets.
 * Sensitive metadata (type, title, urls, username, password, totp, notes)
 * MUST remain strictly inside `ciphertext`.
 */
export const EncryptedVaultItemSchema = z.object({
  itemId: z.string().min(1),
  version: z.number().int().min(1),
  updatedAt: z.number().int(),
  deleted: z.boolean(),
  ciphertext: z.string().min(1),
});
export type EncryptedVaultItem = z.infer<typeof EncryptedVaultItemSchema>;

export const DecryptedVaultItemSchema = z.object({
  itemId: z.string().min(1),
  version: z.number().int().min(1),
  updatedAt: z.number().int(),
  deleted: z.boolean(),
  payload: VaultItemPayloadSchema,
});
export type DecryptedVaultItem = z.infer<typeof DecryptedVaultItemSchema>;

export const VaultMetaSchema = z.object({
  vaultId: z.string().min(1),
  email: z.string().email(),
  kdfParams: KdfParamsSchema,
  kdfSalt: z.string().min(1),
  encryptedVaultKey: z.string().min(1),
  vaultRevision: z.number().int().min(0),
  updatedAt: z.number().int(),
});
export type VaultMeta = z.infer<typeof VaultMetaSchema>;
