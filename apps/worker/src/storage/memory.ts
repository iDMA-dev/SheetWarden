import {
  EncryptedVaultItemSchema,
  VaultMetaSchema,
  type AuditLogEntry,
  type EncryptedVaultItem,
  type VaultMeta,
} from '@hugo-pass/shared-types';
import { safeJsonParse } from '../security/body-limit.js';
import {
  decryptServerSecret,
  encryptServerSecret,
  isEncryptedEnvelope,
  type ServerEncKeyInput,
  type WorkerEncryptionPurpose,
} from '../security/server-crypto.js';
import type {
  KVStore,
  RateLimitStateResult,
  ServerAuthRecord,
  VaultStorageAdapter,
} from '../types.js';
import {
  ServerAuthRecordSchema,
  WorkerStorageIntegrityError,
} from './google-sheets.js';

interface KvEntry {
  value: string;
  expiresAt?: number;
}

export class MemoryKVStore implements KVStore {
  private readonly store = new Map<string, KvEntry>();
  private readonly rateLimits = new Map<string, RateLimitStateResult>();

  async get(key: string): Promise<string | null> {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== undefined && Date.now() >= entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return entry.value;
  }

  async put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void> {
    const expiresAt =
      options?.expirationTtl !== undefined
        ? Date.now() + options.expirationTtl * 1000
        : undefined;
    this.store.set(key, { value, expiresAt });
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  async putIfAbsent(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<boolean> {
    const now = Date.now();
    const existing = this.store.get(key);
    if (existing && (existing.expiresAt === undefined || now < existing.expiresAt)) {
      return false;
    }
    const expiresAt =
      options?.expirationTtl !== undefined ? now + options.expirationTtl * 1000 : undefined;
    this.store.set(key, { value, expiresAt });
    return true;
  }

  async compareAndSwap(
    key: string,
    expectedValue: string,
    nextValue: string | null,
    options?: { expirationTtl?: number },
  ): Promise<boolean> {
    const now = Date.now();
    const existing = this.store.get(key);
    if (!existing) return false;
    if (existing.expiresAt !== undefined && now >= existing.expiresAt) {
      this.store.delete(key);
      return false;
    }
    if (existing.value !== expectedValue) return false;
    if (nextValue === null) {
      this.store.delete(key);
      return true;
    }
    const expiresAt =
      options?.expirationTtl !== undefined ? now + options.expirationTtl * 1000 : undefined;
    this.store.set(key, { value: nextValue, expiresAt });
    return true;
  }

  async incrementRateLimit(
    key: string,
    windowSeconds: number,
    nowMs = Date.now(),
  ): Promise<RateLimitStateResult> {
    const existing = this.rateLimits.get(key);
    if (!existing || existing.resetAt <= nowMs) {
      const created = { count: 1, resetAt: nowMs + windowSeconds * 1000 };
      this.rateLimits.set(key, created);
      return { ...created };
    }
    existing.count += 1;
    return { ...existing };
  }

  async getRateLimit(
    key: string,
    nowMs = Date.now(),
  ): Promise<RateLimitStateResult | null> {
    const existing = this.rateLimits.get(key);
    if (!existing) return null;
    if (existing.resetAt <= nowMs) {
      this.rateLimits.delete(key);
      return null;
    }
    return { ...existing };
  }

  async resetRateLimit(key: string): Promise<void> {
    this.rateLimits.delete(key);
  }

  async list(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }> {
    const now = Date.now();
    const keys: Array<{ name: string }> = [];
    for (const [name, entry] of this.store.entries()) {
      if (entry.expiresAt !== undefined && now >= entry.expiresAt) {
        this.store.delete(name);
        continue;
      }
      if (!options?.prefix || name.startsWith(options.prefix)) {
        keys.push({ name });
      }
    }
    return { keys };
  }
}

export class MemoryStorageAdapter implements VaultStorageAdapter {
  public rawMeta: string | null = null;
  public rawAuthRecord: string | null = null;
  public items = new Map<string, EncryptedVaultItem>();
  public auditLogs: AuditLogEntry[] = [];
  private readonly serverEncKey?: ServerEncKeyInput;
  private readonly scopeId: string;

  constructor(
    serverEncKey?: ServerEncKeyInput,
    options: { allowPlaintextDev?: boolean; scopeId?: string } = {},
  ) {
    if (!serverEncKey && !options.allowPlaintextDev) {
      throw new WorkerStorageIntegrityError(
        'MemoryStorageAdapter requires serverEncKey unless allowPlaintextDev=true',
      );
    }
    this.serverEncKey = serverEncKey;
    this.scopeId = options.scopeId ?? 'memory-sheet';
  }

  private aad(keyName: string): string {
    return `hugo-pass:${keyName}:v1:${this.scopeId}`;
  }

  private async decodeEntry<T>(
    raw: string | null,
    keyName: string,
    purpose: WorkerEncryptionPurpose,
    schema: import('zod').ZodType<T>,
  ): Promise<T | null> {
    if (!raw) return null;
    let jsonStr: string;
    if (this.serverEncKey) {
      if (!isEncryptedEnvelope(raw)) {
        throw new WorkerStorageIntegrityError(
          `Plaintext '${keyName}' rejected while at-rest encryption is enabled`,
        );
      }
      try {
        jsonStr = await decryptServerSecret(
          this.serverEncKey,
          raw,
          this.aad(keyName),
          purpose,
        );
      } catch {
        throw new WorkerStorageIntegrityError(
          `Failed to decrypt or verify '${keyName}'`,
        );
      }
    } else {
      if (isEncryptedEnvelope(raw)) {
        throw new WorkerStorageIntegrityError(
          `Encrypted '${keyName}' cannot be read without serverEncKey`,
        );
      }
      jsonStr = raw;
    }

    const validated = schema.safeParse(safeJsonParse(jsonStr));
    if (!validated.success) {
      throw new WorkerStorageIntegrityError(`Invalid '${keyName}' schema`);
    }
    return validated.data;
  }

  private async encodeEntry<T>(
    value: T,
    keyName: string,
    purpose: WorkerEncryptionPurpose,
    schema: import('zod').ZodType<T>,
  ): Promise<string> {
    const validated = schema.parse(value);
    const jsonStr = JSON.stringify(validated);
    if (!this.serverEncKey) return jsonStr;
    return encryptServerSecret(this.serverEncKey, jsonStr, this.aad(keyName), purpose);
  }

  async ensureSchema(): Promise<void> {
    // No-op for in-memory storage
  }

  async getVaultMeta(): Promise<VaultMeta | null> {
    return this.decodeEntry(this.rawMeta, 'vault_meta', 'meta', VaultMetaSchema);
  }

  async saveVaultMeta(meta: VaultMeta): Promise<void> {
    this.rawMeta = await this.encodeEntry(meta, 'vault_meta', 'meta', VaultMetaSchema);
  }

  async getAuthRecord(): Promise<ServerAuthRecord | null> {
    return this.decodeEntry(
      this.rawAuthRecord,
      'auth_record',
      'auth',
      ServerAuthRecordSchema,
    );
  }

  async saveAuthRecord(record: ServerAuthRecord): Promise<void> {
    this.rawAuthRecord = await this.encodeEntry(
      record,
      'auth_record',
      'auth',
      ServerAuthRecordSchema,
    );
  }

  async listItems(): Promise<EncryptedVaultItem[]> {
    return Array.from(this.items.values()).map((item) => structuredClone(item));
  }

  async upsertItems(items: EncryptedVaultItem[]): Promise<void> {
    for (const item of items) {
      const validated = EncryptedVaultItemSchema.parse(item);
      this.items.set(validated.itemId, structuredClone(validated));
    }
  }

  async appendAuditLog(entry: AuditLogEntry): Promise<void> {
    this.auditLogs.push(structuredClone(entry));
  }

  async listAuditLogs(limit = 50): Promise<AuditLogEntry[]> {
    return this.auditLogs.slice(-limit).reverse().map((e) => structuredClone(e));
  }
}
