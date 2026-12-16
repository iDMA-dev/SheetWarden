import type {
  AuditLogEntry,
  DevicePlatform,
  EncryptedVaultItem,
  VaultMeta,
} from '@hugo-pass/shared-types';

export interface KVStore {
  get(key: string): Promise<string | null>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void>;
  delete(key: string): Promise<void>;
  list?(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }>;
}

export interface WorkerEnv {
  HUGO_PASS_KV: KVStore;
  SETUP_TOKEN: string;
  JWT_SECRET: string;
  SERVER_ENC_KEY: string;
  ALLOWED_ORIGINS?: string;
  STORAGE_MODE?: string;
  GOOGLE_SERVICE_ACCOUNT_EMAIL?: string;
  GOOGLE_PRIVATE_KEY?: string;
  GOOGLE_SPREADSHEET_ID?: string;
}

export interface ServerAuthRecord {
  serverSalt: string;
  serverAuthHash: string;
  encryptedTotpSecret: string;
  recoveryCodeHashes: string[];
  updatedAt: number;
}

export interface DeviceSessionRecord {
  deviceId: string;
  deviceName: string;
  devicePlatform: DevicePlatform;
  refreshTokenHash: string;
  previousRefreshTokenHash?: string;
  createdAt: number;
  lastUsedAt: number;
  revoked: boolean;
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
