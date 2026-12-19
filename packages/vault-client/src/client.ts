import {
  DEFAULT_KDF_PARAMS,
  base64UrlToBytes,
  buildOtpAuthUri,
  bytesToBase64Url,
  decryptVaultItem,
  deriveKeyHierarchy,
  encryptVaultItem,
  generateItemId,
  generateKdfSalt,
  generateRecoveryCodes,
  generateSecretKey,
  generateTotpCode,
  generateTotpSecret,
  generateVaultId,
  generateVaultKey,
  unwrapVaultKey,
  wipeBytes,
  wrapVaultKey,
} from '@hugo-pass/crypto-core';
import type {
  AuditLogEntry,
  AuthParamsResponse,
  DecryptedVaultItem,
  DevicePlatform,
  DeviceSessionInfo,
  EncryptedVaultItem,
  KdfParams,
  LoginResponse,
  RefreshTokenResponse,
  RotateMasterResponse,
  SyncPullResponse,
  SyncPushResponse,
  VaultItemPayload,
  VaultMeta,
  VaultRevisionResponse,
  Verify2FAResponse,
} from '@hugo-pass/shared-types';

export interface HugoPassClientOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
}

export interface InitializeVaultInput {
  setupToken: string;
  email: string;
  masterPassword: string;
  kdfParams?: KdfParams;
  issuerName?: string;
}

export interface EmergencyKitBundle {
  vaultId: string;
  email: string;
  secretKey: string;
  totpSecret: string;
  otpauthUri: string;
  recoveryCodes: string[];
}

export interface LoginAndUnlockInput {
  email: string;
  masterPassword: string;
  secretKey: string;
  totpCode?: string;
  recoveryCode?: string;
  deviceName: string;
  devicePlatform: DevicePlatform;
}

export interface RotateMasterInput {
  email: string;
  currentPassword: string;
  currentSecretKey: string;
  newPassword: string;
  newSecretKey?: string;
  newKdfParams?: KdfParams;
  totpCode: string;
  revokeOtherDevices?: boolean;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export class HugoPassClient {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof fetch;

  private vaultKey: Uint8Array | null = null;
  private vaultMeta: VaultMeta | null = null;
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private deviceId: string | null = null;
  private cachedItems = new Map<string, DecryptedVaultItem>();

  constructor(options: HugoPassClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    const rawFetch = options.fetchImpl;
    this.fetchFn =
      !rawFetch || rawFetch === globalThis.fetch
        ? (input, init) => globalThis.fetch(input, init)
        : (input, init) => rawFetch(input, init);
  }

  public isUnlocked(): boolean {
    return this.vaultKey !== null && this.vaultMeta !== null;
  }

  public getVaultMeta(): VaultMeta | null {
    return this.vaultMeta ? structuredClone(this.vaultMeta) : null;
  }

  public getCachedItems(includeDeleted = false): DecryptedVaultItem[] {
    const all = Array.from(this.cachedItems.values());
    return includeDeleted ? all : all.filter((i) => !i.deleted);
  }

  /**
   * Immediately zeroizes the decrypted Vault Key from RAM and clears cached items.
   */
  public lock(): void {
    if (this.vaultKey) {
      wipeBytes(this.vaultKey);
      this.vaultKey = null;
    }
    this.cachedItems.clear();
  }

  public async logout(): Promise<void> {
    if (this.accessToken) {
      try {
        await this.request('/api/v1/auth/logout', { method: 'POST' }, true);
      } catch {
        // Best-effort server logout
      }
    }
    this.lock();
    this.accessToken = null;
    this.refreshToken = null;
    this.deviceId = null;
    this.vaultMeta = null;
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    authenticated = false,
    retryOn401 = true,
  ): Promise<T> {
    const headers = new Headers(init.headers);
    if (init.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (authenticated) {
      if (!this.accessToken) {
        throw new Error('Not authenticated');
      }
      headers.set('Authorization', `Bearer ${this.accessToken}`);
    }

    const resp = await this.fetchFn(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });

    if (
      resp.status === 401 &&
      authenticated &&
      retryOn401 &&
      this.refreshToken &&
      this.deviceId
    ) {
      await this.refreshSession();
      return this.request<T>(path, init, true, false);
    }

    const text = await resp.text();
    const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    if (!resp.ok) {
      throw new ApiError(
        resp.status,
        String(data.error ?? 'HTTP_ERROR'),
        String(data.message ?? `Request failed with status ${resp.status}`),
        data,
      );
    }
    return data as T;
  }

  /**
   * Generates VaultKey, Secret Key, 2FA TOTP secret, and Recovery Codes locally,
   * wraps VaultKey with Master Encryption Key, and initializes the Cloudflare Worker.
   */
  public async initializeVault(
    input: InitializeVaultInput,
  ): Promise<EmergencyKitBundle> {
    const kdfParams = input.kdfParams ?? DEFAULT_KDF_PARAMS;
    const vaultId = generateVaultId();
    const secretKey = generateSecretKey();
    const kdfSalt = generateKdfSalt();
    const vaultKey = generateVaultKey();
    const totpSecret = generateTotpSecret();
    const recoveryCodes = generateRecoveryCodes(10);

    const { masterEncryptionKey, clientAuthProof } = deriveKeyHierarchy({
      masterPassword: input.masterPassword,
      secretKey,
      email: input.email,
      kdfSalt,
      kdfParams,
    });

    try {
      const encryptedVaultKey = await wrapVaultKey(
        masterEncryptionKey,
        vaultKey,
        vaultId,
      );

      await this.request('/api/v1/setup', {
        method: 'POST',
        headers: { 'X-Setup-Token': input.setupToken },
        body: JSON.stringify({
          vaultId,
          email: input.email.trim().toLowerCase(),
          kdfParams,
          kdfSalt: bytesToBase64Url(kdfSalt),
          clientAuthProof,
          encryptedVaultKey,
          totpSecret,
          recoveryCodes,
        }),
      });

      const otpauthUri = buildOtpAuthUri({
        issuer: input.issuerName ?? 'HugoPass',
        accountName: input.email.trim().toLowerCase(),
        secret: totpSecret,
      });

      return {
        vaultId,
        email: input.email.trim().toLowerCase(),
        secretKey,
        totpSecret,
        otpauthUri,
        recoveryCodes,
      };
    } finally {
      wipeBytes(masterEncryptionKey, vaultKey);
    }
  }

  /**
   * Zero-Knowledge login + 2FA + local VaultKey unwrap into RAM.
   */
  public async loginAndUnlock(input: LoginAndUnlockInput): Promise<Verify2FAResponse> {
    const params = await this.request<AuthParamsResponse>('/api/v1/auth/params', {
      method: 'POST',
      body: JSON.stringify({ email: input.email }),
    });

    const kdfSaltBytes = base64UrlToBytes(params.kdfSalt);
    const { masterEncryptionKey, clientAuthProof } = deriveKeyHierarchy({
      masterPassword: input.masterPassword,
      secretKey: input.secretKey,
      email: input.email,
      kdfSalt: kdfSaltBytes,
      kdfParams: params.kdfParams,
    });

    try {
      const loginResp = await this.request<LoginResponse>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: input.email,
          clientAuthProof,
        }),
      });

      const verifyResp = await this.request<Verify2FAResponse>(
        '/api/v1/auth/verify-2fa',
        {
          method: 'POST',
          body: JSON.stringify({
            mfaChallengeToken: loginResp.mfaChallengeToken,
            ...(input.totpCode ? { totpCode: input.totpCode } : {}),
            ...(input.recoveryCode ? { recoveryCode: input.recoveryCode } : {}),
            deviceName: input.deviceName,
            devicePlatform: input.devicePlatform,
          }),
        },
      );

      const unwrappedVaultKey = await unwrapVaultKey(
        masterEncryptionKey,
        verifyResp.vaultMeta.encryptedVaultKey,
        verifyResp.vaultMeta.vaultId,
      );

      this.lock();
      this.vaultKey = unwrappedVaultKey;
      this.vaultMeta = verifyResp.vaultMeta;
      this.accessToken = verifyResp.accessToken;
      this.refreshToken = verifyResp.refreshToken;
      this.deviceId = verifyResp.deviceId;

      return verifyResp;
    } finally {
      wipeBytes(masterEncryptionKey);
    }
  }

  public async refreshSession(): Promise<RefreshTokenResponse> {
    if (!this.deviceId || !this.refreshToken) {
      throw new Error('No active refresh token');
    }
    const resp = await this.request<RefreshTokenResponse>('/api/v1/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({
        deviceId: this.deviceId,
        refreshToken: this.refreshToken,
      }),
    });
    this.accessToken = resp.accessToken;
    this.refreshToken = resp.refreshToken;
    return resp;
  }

  public async getServerRevision(): Promise<VaultRevisionResponse> {
    return this.request<VaultRevisionResponse>('/api/v1/vault/revision', {}, true);
  }

  public async syncPull(): Promise<DecryptedVaultItem[]> {
    if (!this.vaultKey) {
      throw new Error('Vault is locked');
    }
    const pull = await this.request<SyncPullResponse>('/api/v1/vault/sync', {}, true);
    if (
      this.vaultMeta &&
      pull.vaultMeta.vaultRevision < this.vaultMeta.vaultRevision
    ) {
      throw new Error(
        `Vault rollback detected: local revision ${this.vaultMeta.vaultRevision} > server revision ${pull.vaultMeta.vaultRevision}`,
      );
    }
    this.vaultMeta = pull.vaultMeta;

    const decrypted: DecryptedVaultItem[] = [];
    const nextCache = new Map<string, DecryptedVaultItem>();
    for (const item of pull.items) {
      const payload = await decryptVaultItem(
        this.vaultKey,
        pull.vaultMeta.vaultId,
        item.itemId,
        item.version,
        item.ciphertext,
      );
      const record: DecryptedVaultItem = {
        itemId: item.itemId,
        version: item.version,
        updatedAt: item.updatedAt,
        deleted: item.deleted,
        payload,
      };
      nextCache.set(item.itemId, record);
      decrypted.push(record);
    }

    this.cachedItems = nextCache;
    return this.getCachedItems(false);
  }

  public async saveItem(
    payload: VaultItemPayload,
    existing?: Pick<EncryptedVaultItem, 'itemId' | 'version'>,
  ): Promise<DecryptedVaultItem> {
    if (!this.vaultKey || !this.vaultMeta) {
      throw new Error('Vault is locked');
    }

    const itemId = existing?.itemId ?? generateItemId();
    const expectedVersion = existing?.version ?? 0;
    const nextVersion = expectedVersion + 1;
    const updatedAt = Date.now();

    const ciphertext = await encryptVaultItem(
      this.vaultKey,
      this.vaultMeta.vaultId,
      itemId,
      nextVersion,
      payload,
    );

    const pushResp = await this.request<SyncPushResponse>(
      '/api/v1/vault/items',
      {
        method: 'POST',
        body: JSON.stringify({
          mutations: [
            {
              itemId,
              expectedVersion,
              updatedAt,
              deleted: false,
              ciphertext,
            },
          ],
        }),
      },
      true,
    );

    this.vaultMeta = {
      ...this.vaultMeta,
      vaultRevision: pushResp.vaultRevision,
      updatedAt,
    };

    const record: DecryptedVaultItem = {
      itemId,
      version: nextVersion,
      updatedAt,
      deleted: false,
      payload,
    };
    this.cachedItems.set(itemId, record);
    return record;
  }

  public async deleteItem(
    existing: DecryptedVaultItem,
  ): Promise<DecryptedVaultItem> {
    if (!this.vaultKey || !this.vaultMeta) {
      throw new Error('Vault is locked');
    }

    const nextVersion = existing.version + 1;
    const updatedAt = Date.now();
    // Wipe sensitive fields in tombstone payload while keeping valid schema
    const tombstonePayload: VaultItemPayload = {
      type: existing.payload.type,
      title: '[deleted]',
    };
    const ciphertext = await encryptVaultItem(
      this.vaultKey,
      this.vaultMeta.vaultId,
      existing.itemId,
      nextVersion,
      tombstonePayload,
    );

    const pushResp = await this.request<SyncPushResponse>(
      '/api/v1/vault/items',
      {
        method: 'POST',
        body: JSON.stringify({
          mutations: [
            {
              itemId: existing.itemId,
              expectedVersion: existing.version,
              updatedAt,
              deleted: true,
              ciphertext,
            },
          ],
        }),
      },
      true,
    );

    this.vaultMeta = {
      ...this.vaultMeta,
      vaultRevision: pushResp.vaultRevision,
      updatedAt,
    };

    const record: DecryptedVaultItem = {
      itemId: existing.itemId,
      version: nextVersion,
      updatedAt,
      deleted: true,
      payload: tombstonePayload,
    };
    this.cachedItems.set(existing.itemId, record);
    return record;
  }

  public async rotateMasterPassword(
    input: RotateMasterInput,
  ): Promise<RotateMasterResponse> {
    if (!this.vaultKey || !this.vaultMeta) {
      throw new Error('Vault must be unlocked to rotate Master Password');
    }

    const currentSalt = base64UrlToBytes(this.vaultMeta.kdfSalt);
    const currentDerived = deriveKeyHierarchy({
      masterPassword: input.currentPassword,
      secretKey: input.currentSecretKey,
      email: input.email,
      kdfSalt: currentSalt,
      kdfParams: this.vaultMeta.kdfParams,
    });

    const newKdfParams = input.newKdfParams ?? this.vaultMeta.kdfParams;
    const newKdfSalt = generateKdfSalt();
    const newSecretKey = input.newSecretKey ?? input.currentSecretKey;
    const newDerived = deriveKeyHierarchy({
      masterPassword: input.newPassword,
      secretKey: newSecretKey,
      email: input.email,
      kdfSalt: newKdfSalt,
      kdfParams: newKdfParams,
    });

    try {
      const newEncryptedVaultKey = await wrapVaultKey(
        newDerived.masterEncryptionKey,
        this.vaultKey,
        this.vaultMeta.vaultId,
      );

      const resp = await this.request<RotateMasterResponse>(
        '/api/v1/auth/rotate-master',
        {
          method: 'POST',
          body: JSON.stringify({
            currentClientAuthProof: currentDerived.clientAuthProof,
            totpCode: input.totpCode,
            newKdfParams,
            newKdfSalt: bytesToBase64Url(newKdfSalt),
            newClientAuthProof: newDerived.clientAuthProof,
            newEncryptedVaultKey,
            revokeOtherDevices: input.revokeOtherDevices ?? true,
          }),
        },
        true,
      );

      this.vaultMeta = resp.vaultMeta;
      if (resp.accessToken) {
        this.accessToken = resp.accessToken;
      }
      if (resp.refreshToken) {
        this.refreshToken = resp.refreshToken;
      }
      return resp;
    } finally {
      wipeBytes(currentDerived.masterEncryptionKey, newDerived.masterEncryptionKey);
    }
  }

  public async listDevices(): Promise<DeviceSessionInfo[]> {
    const resp = await this.request<{ devices: DeviceSessionInfo[] }>(
      '/api/v1/auth/devices',
      {},
      true,
    );
    return resp.devices;
  }

  public async revokeDevice(deviceId: string): Promise<void> {
    await this.request(
      `/api/v1/auth/devices/${encodeURIComponent(deviceId)}`,
      { method: 'DELETE' },
      true,
    );
  }

  public async getAuditLogs(limit = 50): Promise<AuditLogEntry[]> {
    const resp = await this.request<{ entries: AuditLogEntry[] }>(
      `/api/v1/audit?limit=${limit}`,
      {},
      true,
    );
    return resp.entries;
  }

  public getItemTotpCode(item: DecryptedVaultItem): ReturnType<typeof generateTotpCode> | null {
    if (!item.payload.totp) return null;
    return generateTotpCode(item.payload.totp.secret, {
      digits: item.payload.totp.digits,
      period: item.payload.totp.period,
      algorithm: item.payload.totp.algorithm,
    });
  }
}
