import { z } from 'zod';
import { EncryptedVaultItemSchema, VaultMetaSchema } from './vault.js';

export const VaultRevisionResponseSchema = z.object({
  vaultRevision: z.number().int().min(0),
  updatedAt: z.number().int(),
});
export type VaultRevisionResponse = z.infer<typeof VaultRevisionResponseSchema>;

export const SyncPullResponseSchema = z.object({
  vaultMeta: VaultMetaSchema,
  items: z.array(EncryptedVaultItemSchema),
});
export type SyncPullResponse = z.infer<typeof SyncPullResponseSchema>;

export const PushItemMutationSchema = z
  .object({
    itemId: z.string().min(1).max(128),
    expectedVersion: z.number().int().min(0).max(1_000_000_000),
    updatedAt: z.number().int().min(0),
    deleted: z.boolean(),
    ciphertext: z.string().min(1).max(524288),
  })
  .strict();
export type PushItemMutation = z.infer<typeof PushItemMutationSchema>;

export const SyncPushRequestSchema = z
  .object({
    mutations: z.array(PushItemMutationSchema).min(1).max(200),
  })
  .strict();
export type SyncPushRequest = z.infer<typeof SyncPushRequestSchema>;

export const SyncPushResponseSchema = z.object({
  vaultRevision: z.number().int().min(1),
  updatedItems: z.array(EncryptedVaultItemSchema),
});
export type SyncPushResponse = z.infer<typeof SyncPushResponseSchema>;

export const SyncConflictItemSchema = z.object({
  itemId: z.string().min(1),
  expectedVersion: z.number().int().min(0),
  serverItem: EncryptedVaultItemSchema.nullable(),
});
export type SyncConflictItem = z.infer<typeof SyncConflictItemSchema>;

export const SyncConflictResponseSchema = z.object({
  error: z.literal('CONFLICT'),
  conflicts: z.array(SyncConflictItemSchema),
});
export type SyncConflictResponse = z.infer<typeof SyncConflictResponseSchema>;

export const AuditLogEventSchema = z.enum([
  'VAULT_SETUP',
  'LOGIN_PASSWORD_OK',
  'LOGIN_PASSWORD_FAIL',
  'LOGIN_2FA_OK',
  'LOGIN_2FA_FAIL',
  'LOGIN_RECOVERY_OK',
  'TOKEN_REFRESH_REUSE_DETECTED',
  'DEVICE_REVOKED',
  'SESSION_REVOKED',
  'VAULT_SYNC_PUSH',
  'MASTER_ROTATED',
  'ROLLBACK_DETECTED',
  'INTEGRITY_FAILURE',
]);
export type AuditLogEvent = z.infer<typeof AuditLogEventSchema>;

export const AuditLogEntrySchema = z.object({
  timestamp: z.string().min(1),
  event: AuditLogEventSchema,
  deviceId: z.string(),
  deviceName: z.string(),
  ipHash: z.string(),
  status: z.enum(['SUCCESS', 'FAILURE', 'ALERT']),
  detail: z.string().optional(),
});
export type AuditLogEntry = z.infer<typeof AuditLogEntrySchema>;
