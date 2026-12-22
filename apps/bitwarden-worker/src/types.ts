export interface RateLimitStateResult {
  count: number;
  resetAt: number;
}

export interface SecurityAuditChainInput {
  timestamp: string;
  event: string;
  subjectHash: string;
  deviceId: string;
  ipHash: string;
  status: 'SUCCESS' | 'FAILURE' | 'ALERT';
  detail?: string;
}

export interface SecurityAuditChainRecord extends SecurityAuditChainInput {
  id: number;
  prevHash: string;
  entryHash: string;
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
  putIfAbsent(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<boolean>;
  compareAndSwap(
    key: string,
    expectedValue: string,
    nextValue: string | null,
    options?: { expirationTtl?: number },
  ): Promise<boolean>;
  consumeOnce(key: string): Promise<string | null>;
  incrementRateLimit(
    key: string,
    windowSeconds: number,
    nowMs?: number,
  ): Promise<RateLimitStateResult>;
  getRateLimit(key: string, nowMs?: number): Promise<RateLimitStateResult | null>;
  resetRateLimit(key: string): Promise<void>;
  appendAuditChain?(entry: SecurityAuditChainInput): Promise<void>;
  listAuditChain?(
    limit?: number,
    options?: { subjectHash?: string },
  ): Promise<SecurityAuditChainRecord[]>;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ meta?: { changes?: number } } | unknown>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface BitwardenWorkerEnv {
  BW_DB?: D1DatabaseLike;
  BW_KV?: KVStore;
  JWT_SECRET: string;
  SERVER_ENC_KEY: string;
  SERVER_ENC_KEY_ID?: string;
  SERVER_ENC_KEY_PREVIOUS?: string;
  STORAGE_MODE?: string;
  ENCRYPT_SHEET_AT_REST?: string;
  ALLOW_UNENCRYPTED_SHEET_IN_DEV?: string;
  ALLOW_INSECURE_HTTP?: string;
  ALLOW_SAME_IP_REGISTRATION?: string;
  MAINTENANCE_READ_ONLY?: string;
  PUBLIC_BASE_URL?: string;
  BACKUP_SERVER_URL?: string;
  ALLOWED_BW_ORIGINS?: string;
  ALLOWED_EMAILS?: string;
  ALLOWED_EMAIL?: string;
  GOOGLE_OAUTH_CLIENT_ID?: string;
  GOOGLE_OAUTH_CLIENT_SECRET?: string;
  GOOGLE_PICKER_API_KEY?: string;
  GOOGLE_APP_ID?: string;
  GOOGLE_SERVICE_ACCOUNT_EMAIL?: string;
  GOOGLE_PRIVATE_KEY?: string;
  GOOGLE_SPREADSHEET_ID?: string;
}

export interface UserStorageBinding {
  email: string;
  googleSub?: string;
  userId?: string;
  provider: 'google-oauth' | 'service-account';
  spreadsheetId: string;
  spreadsheetName: string;
  folderId?: string;
  folderName?: string;
  oauthClientId?: string;
  encryptedOAuthClientSecret?: string;
  encryptedRefreshToken?: string;
  createdAt: string;
  updatedAt: string;
}

export interface DisconnectedVaultRecord {
  email: string;
  googleSub?: string;
  userId: string;
  lastSpreadsheetId: string;
  disconnectedAt: string;
}

export interface PortalSessionRecord {
  sessionId: string;
  email: string;
  googleSub?: string;
  csrfToken: string;
  portalGeneration?: number;
  oauthClientId?: string;
  encryptedOAuthClientSecret?: string;
  encryptedRefreshToken: string;
  createdAt: number;
  expiresAt: number;
}

export interface OAuthStateRecord {
  mode: 'server' | 'byo';
  browserBindingHash: string;
  encryptedCodeVerifier: string;
  oauthClientId?: string;
  encryptedOAuthClientSecret?: string;
  createdAt: number;
  expiresAt: number;
}

export interface RegistrationCodeRecord {
  codeHash: string;
  encryptedCode: string;
  ipHash?: string | null;
  createdAt: number;
  expiresAt: number;
}

export interface BwUserRecord {
  id: string;
  email: string;
  name: string | null;
  masterPasswordSalt: string;
  masterPasswordHash: string;
  masterPasswordHint: string | null;
  key: string;
  keyId?: string | null;
  publicKey: string | null;
  privateKey: string | null;
  signedPublicKey?: string | null;
  signatureKeyPair?: {
    signatureAlgorithm?: string;
    wrappedSigningKey: string;
    verifyingKey: string;
  } | null;
  securityState?: {
    securityState: string;
    securityVersion: number;
  } | null;
  kdf: number; // 0 = PBKDF2-SHA256, 1 = Argon2id
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
  securityStamp: string;
  authGeneration?: number;
  revisionDate: number; // epoch ms
  twoFactorEnabled: boolean;
  encryptedTotpSecret?: string;
  pendingEncryptedTotpSecret?: string;
  recoveryCodeHash?: string;
  createdAt: string;
  updatedAt: string;
}

export interface BwFolderRecord {
  id: string;
  userId: string;
  name: string;
  revisionDate: string;
}

export interface BwCipherRecord {
  id: string;
  userId: string;
  type: number; // 1 = Login, 2 = SecureNote, 3 = Card, 4 = Identity, 5 = SSH Key
  folderId: string | null;
  organizationId: null;
  name: string | null;
  notes: string | null;
  key?: string | null;
  fields: unknown[] | null;
  login: Record<string, unknown> | null;
  secureNote: Record<string, unknown> | null;
  card: Record<string, unknown> | null;
  identity: Record<string, unknown> | null;
  sshKey?: Record<string, unknown> | null;
  favorite: boolean;
  reprompt: number;
  passwordHistory: unknown[] | null;
  creationDate: string;
  revisionDate: string;
  deletedDate: string | null;
}

export interface BwDeviceRecord {
  deviceIdentifier: string;
  deviceName: string;
  deviceType: number;
  userId: string;
  securityStamp: string;
  authGeneration: number;
  tokenFamilyId: string;
  refreshTokenHash: string;
  previousRefreshTokenHash?: string;
  createdAt: number;
  lastUsedAt: number;
  expiresAt: number;
  revoked: boolean;
}

export interface RefreshTokenIndexRecord {
  userId: string;
  deviceIdentifier: string;
  tokenFamilyId: string;
  state?: 'active' | 'rotating';
  rotateNonce?: string;
  leaseUntil?: number;
}

export interface BwAuditEntry {
  timestamp: string;
  event: string;
  deviceId: string;
  ipHash: string;
  status: 'SUCCESS' | 'FAILURE' | 'ALERT';
  detail?: string;
}
