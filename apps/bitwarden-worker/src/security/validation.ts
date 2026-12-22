import { z } from 'zod';

export const BODY_LIMITS = {
  AUTH_SMALL: 16 * 1024, // 16 KiB (prelogin, verify-password, portal small calls)
  REGISTER: 64 * 1024, // 64 KiB
  LOGIN: 16 * 1024, // 16 KiB
  FOLDER: 8 * 1024, // 8 KiB
  CIPHER: 256 * 1024, // 256 KiB per single cipher
  BULK_IDS: 64 * 1024, // 64 KiB (up to 500 IDs)
  IMPORT: 2 * 1024 * 1024, // 2 MiB hard cap on vault import
} as const;

export const MAX_BULK_IDS = 500;
export const MAX_IMPORT_FOLDERS = 200;
export const MAX_IMPORT_CIPHERS = 500;
export const MAX_IMPORT_RELATIONSHIPS = 1000;

const emailSchema = z.string().trim().email().max(254);
const safeIdSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[a-zA-Z0-9_-]+$/, 'Invalid identifier format');

const bwEncryptedStringSchema = z.string().min(1).max(32768);
const bwOptionalEncryptedStringSchema = z.string().max(65536).nullable().optional();

export function validateBwKdfParams(params: {
  kdf: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}): { ok: true } | { ok: false; error: string } {
  const { kdf, kdfIterations, kdfMemory, kdfParallelism } = params;
  if (!Number.isInteger(kdf) || (kdf !== 0 && kdf !== 1)) {
    return { ok: false, error: 'Unsupported kdf type (must be 0=PBKDF2 or 1=Argon2id)' };
  }
  if (kdf === 0) {
    if (!Number.isInteger(kdfIterations) || kdfIterations < 100_000 || kdfIterations > 2_000_000) {
      return {
        ok: false,
        error: 'PBKDF2 kdfIterations must be an integer between 100,000 and 2,000,000',
      };
    }
    if (kdfMemory !== null || kdfParallelism !== null) {
      return {
        ok: false,
        error: 'PBKDF2 must not specify kdfMemory or kdfParallelism',
      };
    }
    return { ok: true };
  }

  // Argon2id (kdf === 1): Bitwarden uses MiB for kdfMemory (typically 64 MiB)
  if (!Number.isInteger(kdfIterations) || kdfIterations < 1 || kdfIterations > 20) {
    return {
      ok: false,
      error: 'Argon2id kdfIterations must be an integer between 1 and 20',
    };
  }
  if (kdfMemory === null || !Number.isInteger(kdfMemory) || kdfMemory < 16 || kdfMemory > 1024) {
    return {
      ok: false,
      error: 'Argon2id kdfMemory must be an integer between 16 and 1024 MiB',
    };
  }
  if (
    kdfParallelism === null ||
    !Number.isInteger(kdfParallelism) ||
    kdfParallelism < 1 ||
    kdfParallelism > 16
  ) {
    return {
      ok: false,
      error: 'Argon2id kdfParallelism must be an integer between 1 and 16',
    };
  }
  return { ok: true };
}

export const PreloginSchema = z
  .object({
    email: emailSchema.optional(),
  })
  .passthrough();

export const SendVerificationEmailSchema = z
  .object({
    email: emailSchema,
    name: z.string().max(150).nullable().optional(),
    receiveMarketingEmails: z.boolean().optional(),
  })
  .passthrough();

const KdfObjSchema = z
  .object({
    kdfType: z.number().int().min(0).max(1).optional(),
    kdf: z.number().int().min(0).max(1).optional(),
    iterations: z.number().int().min(1).max(2_000_000).optional(),
    kdfIterations: z.number().int().min(1).max(2_000_000).optional(),
    memory: z.number().int().min(1).max(1024).nullable().optional(),
    kdfMemory: z.number().int().min(1).max(1024).nullable().optional(),
    parallelism: z.number().int().min(1).max(16).nullable().optional(),
    kdfParallelism: z.number().int().min(1).max(16).nullable().optional(),
  })
  .passthrough();

const AuthObjSchema = z
  .object({
    masterPasswordAuthenticationHash: z.string().min(1).max(512).optional(),
    MasterPasswordAuthenticationHash: z.string().min(1).max(512).optional(),
    hash: z.string().min(1).max(512).optional(),
    masterPasswordHash: z.string().min(1).max(512).optional(),
    kdf: KdfObjSchema.optional(),
    Kdf: KdfObjSchema.optional(),
    salt: z.string().max(256).optional(),
  })
  .passthrough();

const UnlockObjSchema = z
  .object({
    masterKeyWrappedUserKey: z.string().min(1).max(8192).optional(),
    masterKeyEncryptedUserKey: z.string().min(1).max(8192).optional(),
    key: z.string().min(1).max(8192).optional(),
    containedKeyId: z.string().max(128).nullable().optional(),
    kdf: KdfObjSchema.optional(),
    Kdf: KdfObjSchema.optional(),
    salt: z.string().max(256).optional(),
  })
  .passthrough();

const PkeKeyPairSchema = z
  .object({
    publicKey: z.string().max(16384).nullable().optional(),
    wrappedPrivateKey: z.string().max(32768).nullable().optional(),
    signedPublicKey: z.string().max(32768).nullable().optional(),
  })
  .passthrough();

const SigKeyPairSchema = z
  .object({
    signatureAlgorithm: z.string().max(64).optional(),
    wrappedSigningKey: z.string().max(32768).optional(),
    verifyingKey: z.string().max(16384).optional(),
  })
  .passthrough();

const SecurityStateSchema = z
  .object({
    securityState: z.string().max(4096).optional(),
    securityVersion: z.number().int().min(0).max(1000).optional(),
  })
  .passthrough();

const AccountKeysSchema = z
  .object({
    publicKeyEncryptionKeyPair: PkeKeyPairSchema.optional(),
    PublicKeyEncryptionKeyPair: PkeKeyPairSchema.optional(),
    signatureKeyPair: SigKeyPairSchema.optional(),
    SignatureKeyPair: SigKeyPairSchema.optional(),
    securityState: SecurityStateSchema.optional(),
    SecurityState: SecurityStateSchema.optional(),
    accountPublicKey: z.string().max(16384).optional(),
    userKeyEncryptedAccountPrivateKey: z.string().max(32768).optional(),
  })
  .passthrough();

const LegacyKeysSchema = z
  .object({
    publicKey: z.string().max(16384).optional(),
    encryptedPrivateKey: z.string().max(32768).optional(),
  })
  .passthrough();

export const RegisterPayloadSchema = z
  .object({
    email: emailSchema,
    name: z.string().max(150).nullable().optional(),
    masterPasswordHash: z.string().min(1).max(512).optional(),
    masterPasswordHint: z.string().max(500).nullable().optional(),
    userSymmetricKey: z.string().min(1).max(8192).optional(),
    key: z.string().min(1).max(8192).optional(),
    emailVerificationToken: z.string().max(4096).optional(),
    kdf: z.number().int().min(0).max(1).optional(),
    kdfIterations: z.number().int().min(1).max(2_000_000).optional(),
    kdfMemory: z.number().int().min(1).max(1024).nullable().optional(),
    kdfParallelism: z.number().int().min(1).max(16).nullable().optional(),
    masterPasswordAuthentication: AuthObjSchema.optional(),
    MasterPasswordAuthentication: AuthObjSchema.optional(),
    masterPasswordAuthenticationData: AuthObjSchema.optional(),
    masterPasswordUnlock: UnlockObjSchema.optional(),
    MasterPasswordUnlock: UnlockObjSchema.optional(),
    masterPasswordUnlockData: UnlockObjSchema.optional(),
    accountKeys: AccountKeysSchema.optional(),
    AccountKeys: AccountKeysSchema.optional(),
    userAsymmetricKeys: LegacyKeysSchema.optional(),
    keys: LegacyKeysSchema.optional(),
  })
  .passthrough();

export const ConnectTokenFormSchema = z
  .object({
    grant_type: z.enum(['password', 'refresh_token']),
    username: z.string().trim().max(254).optional(),
    password: z.string().max(1024).optional(),
    refresh_token: z.string().max(512).optional(),
    deviceidentifier: z
      .string()
      .trim()
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$/, 'Invalid deviceIdentifier format')
      .optional(),
    devicename: z.string().trim().max(128).optional(),
    devicetype: z
      .string()
      .regex(/^\d{1,3}$/)
      .optional(),
    twofactorprovider: z.string().max(16).optional(),
    twofactortoken: z.string().max(256).optional(),
    twofactorremember: z.string().max(16).optional(),
    scope: z.string().max(256).optional(),
    client_id: z.string().max(128).optional(),
  })
  .passthrough();

export const VerifyPasswordSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512),
  })
  .strict();

export const ChangePasswordSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512),
    newMasterPasswordHash: z.string().min(1).max(512),
    key: bwEncryptedStringSchema,
    masterPasswordHint: z.string().max(500).nullable().optional(),
  })
  .passthrough();

export const ChangeKdfSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512).optional(),
    newMasterPasswordHash: z.string().min(1).max(512).optional(),
    key: z.string().min(1).max(8192).optional(),
    kdf: z.number().int().min(0).max(1).optional(),
    kdfIterations: z.number().int().min(1).max(2_000_000).optional(),
    kdfMemory: z.number().int().min(1).max(1024).nullable().optional(),
    kdfParallelism: z.number().int().min(1).max(16).nullable().optional(),
    authenticationData: z
      .object({
        masterPasswordHash: z.string().min(1).max(512).optional(),
        kdf: z.number().int().min(0).max(1).optional(),
        kdfIterations: z.number().int().min(1).max(2_000_000).optional(),
        kdfMemory: z.number().int().min(1).max(1024).nullable().optional(),
        kdfParallelism: z.number().int().min(1).max(16).nullable().optional(),
      })
      .passthrough()
      .optional(),
    unlockData: z
      .object({
        masterPasswordUserKey: z.string().min(1).max(8192).optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

export const TwoFactorGetAuthSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512),
  })
  .passthrough();

export const TwoFactorEnableSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512),
    token: z.string().trim().min(4).max(16),
    key: z.string().max(128).optional(),
  })
  .passthrough();

export const TwoFactorDisableSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512),
    type: z.number().int().min(0).max(20).optional(),
  })
  .passthrough();

export const TwoFactorRecoverSchema = z
  .object({
    email: emailSchema,
    masterPasswordHash: z.string().min(1).max(512),
    recoveryCode: z.string().trim().min(8).max(128),
  })
  .passthrough();

export const FolderInputSchema = z
  .object({
    name: z.string().min(1).max(4096),
  })
  .passthrough();

const CipherFieldItemSchema = z
  .object({
    type: z.number().int().min(0).max(10).optional(),
    name: bwOptionalEncryptedStringSchema,
    value: bwOptionalEncryptedStringSchema,
    linkedId: z.number().int().nullable().optional(),
  })
  .passthrough();

const CipherPasswordHistoryItemSchema = z
  .object({
    password: z.string().max(8192).nullable().optional(),
    lastUsedDate: z.string().max(64).nullable().optional(),
  })
  .passthrough();

const CipherDataSchema = z
  .object({
    type: z.number().int().min(1).max(5).optional(),
    folderId: safeIdSchema.nullable().optional(),
    name: bwOptionalEncryptedStringSchema,
    notes: bwOptionalEncryptedStringSchema,
    key: z.string().max(8192).nullable().optional(),
    fields: z.array(CipherFieldItemSchema).max(100).nullable().optional(),
    login: z.record(z.string(), z.unknown()).nullable().optional(),
    secureNote: z.record(z.string(), z.unknown()).nullable().optional(),
    card: z.record(z.string(), z.unknown()).nullable().optional(),
    identity: z.record(z.string(), z.unknown()).nullable().optional(),
    sshKey: z.record(z.string(), z.unknown()).nullable().optional(),
    favorite: z.boolean().optional(),
    reprompt: z.number().int().min(0).max(5).optional(),
    passwordHistory: z.array(CipherPasswordHistoryItemSchema).max(50).nullable().optional(),
  })
  .passthrough()
  .superRefine((val, ctx) => {
    for (const sub of [val.login, val.secureNote, val.card, val.identity, val.sshKey]) {
      if (sub && Object.keys(sub).length > 30) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Cipher sub-object contains too many keys',
        });
      }
      if (sub && JSON.stringify(sub).length > 131072) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Cipher sub-object exceeds maximum size',
        });
      }
    }
  });

export const CipherPayloadSchema = z.union([
  z
    .object({
      cipher: CipherDataSchema,
      collectionIds: z.array(z.string().max(128)).max(50).optional(),
    })
    .passthrough(),
  CipherDataSchema,
]);

export const BulkIdsSchema = z
  .object({
    ids: z.array(safeIdSchema).min(1).max(MAX_BULK_IDS),
  })
  .passthrough();

export const MoveCiphersSchema = z
  .object({
    ids: z.array(safeIdSchema).min(1).max(MAX_BULK_IDS),
    folderId: safeIdSchema.nullable().optional(),
  })
  .passthrough();

export const ImportVaultSchema = z
  .object({
    folders: z
      .array(
        z
          .object({
            id: z.string().max(128).optional(),
            name: z.string().min(1).max(4096),
          })
          .passthrough(),
      )
      .max(MAX_IMPORT_FOLDERS)
      .optional(),
    ciphers: z.array(CipherDataSchema).max(MAX_IMPORT_CIPHERS).optional(),
    folderRelationships: z
      .array(
        z.object({
          key: z.number().int().min(0).max(MAX_IMPORT_CIPHERS - 1),
          value: z.number().int().min(0).max(MAX_IMPORT_FOLDERS - 1),
        }),
      )
      .max(MAX_IMPORT_RELATIONSHIPS)
      .optional(),
  })
  .passthrough();

export const PortalOAuthStartSchema = z
  .object({
    clientId: z
      .string()
      .trim()
      .min(10)
      .max(256)
      .refine((v) => !/\s/.test(v), 'Client ID must not contain whitespace'),
    clientSecret: z
      .string()
      .trim()
      .min(8)
      .max(256)
      .refine((v) => !/\s/.test(v), 'Client Secret must not contain whitespace'),
  })
  .strict();

export const PortalCreateVaultSchema = z
  .object({
    folderId: z
      .string()
      .trim()
      .min(1)
      .max(256)
      .regex(/^[a-zA-Z0-9_-]+$/, 'Invalid Drive folder ID')
      .optional(),
    folderName: z.string().trim().min(1).max(128).optional(),
    sheetName: z.string().trim().min(1).max(128).optional(),
    masterPasswordHash: z.string().min(1).max(512).optional(),
    confirmNewVault: z.boolean().optional(),
  })
  .strict();

export const PortalSelectSheetSchema = z
  .object({
    spreadsheetId: z
      .string()
      .trim()
      .min(1)
      .max(256)
      .regex(/^[a-zA-Z0-9_-]+$/, 'Invalid Google Spreadsheet ID'),
    masterPasswordHash: z.string().min(1).max(512).optional(),
  })
  .strict();

export const PortalDisconnectSchema = z
  .object({
    confirm: z.boolean().optional(),
  })
  .strict();

export const PortalVerifyOwnerSchema = z
  .object({
    masterPasswordHash: z.string().min(1).max(512),
  })
  .strict();

export { safeIdSchema };
