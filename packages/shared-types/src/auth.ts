import { z } from 'zod';
import { KdfParamsSchema, VaultMetaSchema } from './vault.js';

export const DevicePlatformSchema = z.enum([
  'macos',
  'windows',
  'chrome-extension',
  'edge-extension',
  'firefox-extension',
  'cli',
  'web',
]);
export type DevicePlatform = z.infer<typeof DevicePlatformSchema>;

export const SetupVaultRequestSchema = z.object({
  vaultId: z.string().min(1),
  email: z.string().email(),
  kdfParams: KdfParamsSchema,
  kdfSalt: z.string().min(1),
  clientAuthProof: z.string().min(16),
  encryptedVaultKey: z.string().min(1),
  totpSecret: z.string().min(16),
  recoveryCodes: z.array(z.string().min(8)).min(4).max(20),
});
export type SetupVaultRequest = z.infer<typeof SetupVaultRequestSchema>;

export const SetupVaultResponseSchema = z.object({
  vaultId: z.string().min(1),
  email: z.string().email(),
  vaultRevision: z.number().int().min(0),
  createdAt: z.number().int(),
});
export type SetupVaultResponse = z.infer<typeof SetupVaultResponseSchema>;

export const AuthParamsRequestSchema = z.object({
  email: z.string().email(),
});
export type AuthParamsRequest = z.infer<typeof AuthParamsRequestSchema>;

export const AuthParamsResponseSchema = z.object({
  vaultId: z.string().min(1),
  kdfParams: KdfParamsSchema,
  kdfSalt: z.string().min(1),
});
export type AuthParamsResponse = z.infer<typeof AuthParamsResponseSchema>;

export const LoginRequestSchema = z.object({
  email: z.string().email(),
  clientAuthProof: z.string().min(16),
});
export type LoginRequest = z.infer<typeof LoginRequestSchema>;

export const LoginResponseSchema = z.object({
  mfaRequired: z.literal(true),
  mfaChallengeToken: z.string().min(1),
  expiresAt: z.number().int(),
});
export type LoginResponse = z.infer<typeof LoginResponseSchema>;

export const Verify2FARequestSchema = z
  .object({
    mfaChallengeToken: z.string().min(1),
    totpCode: z.string().min(6).max(8).optional(),
    recoveryCode: z.string().min(8).optional(),
    deviceName: z.string().min(1).max(100),
    devicePlatform: DevicePlatformSchema,
  })
  .refine((data) => Boolean(data.totpCode) !== Boolean(data.recoveryCode), {
    message: 'Provide exactly one of totpCode or recoveryCode',
  });
export type Verify2FARequest = z.infer<typeof Verify2FARequestSchema>;

export const Verify2FAResponseSchema = z.object({
  accessToken: z.string().min(1),
  refreshToken: z.string().min(1),
  deviceId: z.string().min(1),
  expiresIn: z.number().int().positive(),
  vaultMeta: VaultMetaSchema,
  remainingRecoveryCodes: z.number().int().min(0).optional(),
});
export type Verify2FAResponse = z.infer<typeof Verify2FAResponseSchema>;

export const RefreshTokenRequestSchema = z.object({
  deviceId: z.string().min(1),
  refreshToken: z.string().min(1),
});
export type RefreshTokenRequest = z.infer<typeof RefreshTokenRequestSchema>;

export const RefreshTokenResponseSchema = z.object({
  accessToken: z.string().min(1),
  refreshToken: z.string().min(1),
  deviceId: z.string().min(1),
  expiresIn: z.number().int().positive(),
});
export type RefreshTokenResponse = z.infer<typeof RefreshTokenResponseSchema>;

export const DeviceSessionInfoSchema = z.object({
  deviceId: z.string().min(1),
  deviceName: z.string().min(1),
  devicePlatform: DevicePlatformSchema,
  createdAt: z.number().int(),
  lastUsedAt: z.number().int(),
  current: z.boolean().optional(),
});
export type DeviceSessionInfo = z.infer<typeof DeviceSessionInfoSchema>;

export const RotateMasterRequestSchema = z.object({
  currentClientAuthProof: z.string().min(16),
  totpCode: z.string().min(6).max(8),
  newKdfParams: KdfParamsSchema,
  newKdfSalt: z.string().min(1),
  newClientAuthProof: z.string().min(16),
  newEncryptedVaultKey: z.string().min(1),
  revokeOtherDevices: z.boolean().optional(),
});
export type RotateMasterRequest = z.infer<typeof RotateMasterRequestSchema>;

export const RotateMasterResponseSchema = z.object({
  vaultMeta: VaultMetaSchema,
  revokedDevices: z.number().int().min(0),
});
export type RotateMasterResponse = z.infer<typeof RotateMasterResponseSchema>;
