import type {
  AuditLogEntry,
  EncryptedVaultItem,
  VaultMeta,
} from '@hugo-pass/shared-types';
import type { KVStore, ServerAuthRecord, VaultStorageAdapter } from '../types.js';

interface KvEntry {
  value: string;
  expiresAt?: number;
}

export class MemoryKVStore implements KVStore {
  private readonly store = new Map<string, KvEntry>();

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
  public meta: VaultMeta | null = null;
  public authRecord: ServerAuthRecord | null = null;
  public items = new Map<string, EncryptedVaultItem>();
  public auditLogs: AuditLogEntry[] = [];

  async ensureSchema(): Promise<void> {
    // No-op for in-memory storage
  }

  async getVaultMeta(): Promise<VaultMeta | null> {
    return this.meta ? structuredClone(this.meta) : null;
  }

  async saveVaultMeta(meta: VaultMeta): Promise<void> {
    this.meta = structuredClone(meta);
  }

  async getAuthRecord(): Promise<ServerAuthRecord | null> {
    return this.authRecord ? structuredClone(this.authRecord) : null;
  }

  async saveAuthRecord(record: ServerAuthRecord): Promise<void> {
    this.authRecord = structuredClone(record);
  }

  async listItems(): Promise<EncryptedVaultItem[]> {
    return Array.from(this.items.values()).map((item) => structuredClone(item));
  }

  async upsertItems(items: EncryptedVaultItem[]): Promise<void> {
    for (const item of items) {
      this.items.set(item.itemId, structuredClone(item));
    }
  }

  async appendAuditLog(entry: AuditLogEntry): Promise<void> {
    this.auditLogs.push(structuredClone(entry));
  }

  async listAuditLogs(limit = 50): Promise<AuditLogEntry[]> {
    return this.auditLogs.slice(-limit).reverse().map((e) => structuredClone(e));
  }
}
