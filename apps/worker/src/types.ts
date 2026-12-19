import type {
  AuditLogEntry,
  DevicePlatform,
  EncryptedVaultItem,
  VaultMeta,
} from '@hugo-pass/shared-types';

export interface RateLimitStateResult {
  count: number;
  resetAt: number;
}

export interface KVStore {
  get(key: string): Promise<string | null>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void>;
  delete(key: string): Promise<void>;
  list?(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }>;
  putIfAbsent?(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<boolean>;
  compareAndSwap?(
    key: string,
    expectedValue: string,
    nextValue: string | null,
    options?: { expirationTtl?: number },
  ): Promise<boolean>;
  incrementRateLimit?(
    key: string,
    windowSeconds: number,
    nowMs?: number,
  ): Promise<RateLimitStateResult>;
  getRateLimit?(key: string, nowMs?: number): Promise<RateLimitStateResult | null>;
  resetRateLimit?(key: string): Promise<void>;
}

export interface WorkerEnv {
  HUGO_PASS_KV: KVStore;
  SETUP_TOKEN: string;
  JWT_SECRET: string;
  SERVER_ENC_KEY: string;
  SERVER_ENC_KEY_ID?: string;
  SERVER_ENC_KEY_PREVIOUS?: string;
  ALLOWED_ORIGINS?: string;
  STORAGE_MODE?: string;
  ALLOW_UNENCRYPTED_META_IN_DEV?: string;
  ALLOW_INSECURE_HTTP?: string;
  GOOGLE_SERVICE_ACCOUNT_EMAIL?: string;
  GOOGLE_PRIVATE_KEY?: string;
  GOOGLE_SPREADSHEET_ID?: string;
}

export interface ServerAuthRecord {
  serverSalt: string;
  serverAuthHash: string;
  encryptedTotpSecret: string;
  recoveryCodeHashes: string[];
  authGeneration: number;
  updatedAt: number;
}

export interface DeviceSessionRecord {
  deviceId: string;
  vaultId: string;
  deviceName: string;
  devicePlatform: DevicePlatform;
  authGeneration: number;
  refreshTokenHash: string;
  previousRefreshTokenHash?: string;
  createdAt: number;
  lastUsedAt: number;
  expiresAt: number;
  revoked: boolean;
}

export interface VaultCheckpointRecord {
  vaultId: string;
  vaultRevision: number;
  authGeneration: number;
  itemsDigest: string;
  updatedAt: number;
}

export interface VaultStorageAdapter {
  ensureSchema(): Promise<void>;
  getVaultMeta(): Promise<VaultMeta | null>;
  saveVaultMeta(meta: VaultMeta): Promise<void>;
  getAuthRecord(): Promise<ServerAuthRecord | null>;
  saveAuthRecord(record: ServerAuthRecord): Promise<void>;
  listItems(): Promise<EncryptedVaultItem[]>;
  upsertItems(items: EncryptedVaultItem[]): Promise<void>;
  appendAuditLog(entry: AuditLogEntry): Promise<void>;
  listAuditLogs(limit?: number): Promise<AuditLogEntry[]>;
}
