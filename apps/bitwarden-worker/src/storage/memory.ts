import { decryptAtRest, encryptAtRest } from '../security/crypto.js';
import type {
  BwAuditEntry,
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
  KVStore,
} from '../types.js';
import type { BitwardenStorageAdapter } from './interface.js';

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

export class MemoryBitwardenStorage implements BitwardenStorageAdapter {
  public rawUsers = new Map<string, string>();
  public rawFolders = new Map<string, string>();
  public rawCiphers = new Map<string, string>();
  public auditLogs: BwAuditEntry[] = [];

  constructor(private readonly serverEncKey?: string) {}

  private async encodeCell(obj: unknown, aad: string): Promise<string> {
    const json = JSON.stringify(obj);
    if (!this.serverEncKey) return json;
    return encryptAtRest(this.serverEncKey, json, aad);
  }

  private async decodeCell<T>(cell: string, aad: string): Promise<T> {
    const raw =
      cell.startsWith('v1.gcm.') && this.serverEncKey
        ? await decryptAtRest(this.serverEncKey, cell, aad)
        : cell;
    return JSON.parse(raw) as T;
  }

  async ensureSchema(): Promise<void> {
    // No-op in memory
  }

  async getUserByEmail(email: string): Promise<BwUserRecord | null> {
    const normalized = email.trim().toLowerCase();
    for (const [id, data] of this.rawUsers.entries()) {
      const user = await this.decodeCell<BwUserRecord>(
        data,
        `hugo-bw:sheet:user:v1:${id}`,
      );
      if (user.email === normalized) {
        return user;
      }
    }
    return null;
  }

  async getUserById(userId: string): Promise<BwUserRecord | null> {
    const data = this.rawUsers.get(userId);
    if (!data) return null;
    return this.decodeCell<BwUserRecord>(data, `hugo-bw:sheet:user:v1:${userId}`);
  }

  async saveUser(user: BwUserRecord): Promise<void> {
    const encoded = await this.encodeCell(user, `hugo-bw:sheet:user:v1:${user.id}`);
    this.rawUsers.set(user.id, encoded);
  }

  async listFolders(userId: string): Promise<BwFolderRecord[]> {
    const out: BwFolderRecord[] = [];
    for (const [id, data] of this.rawFolders.entries()) {
      const folder = await this.decodeCell<BwFolderRecord>(
        data,
        `hugo-bw:sheet:folder:v1:${id}`,
      );
      if (folder.userId === userId) {
        out.push(folder);
      }
    }
    return out;
  }

  async upsertFolder(folder: BwFolderRecord): Promise<void> {
    const encoded = await this.encodeCell(folder, `hugo-bw:sheet:folder:v1:${folder.id}`);
    this.rawFolders.set(folder.id, encoded);
  }

  async deleteFolder(userId: string, folderId: string): Promise<void> {
    const data = this.rawFolders.get(folderId);
    if (!data) return;
    const folder = await this.decodeCell<BwFolderRecord>(
      data,
      `hugo-bw:sheet:folder:v1:${folderId}`,
    );
    if (folder.userId === userId) {
      this.rawFolders.delete(folderId);
    }
  }

  async listCiphers(userId: string): Promise<BwCipherRecord[]> {
    const out: BwCipherRecord[] = [];
    for (const [id, data] of this.rawCiphers.entries()) {
      const cipher = await this.decodeCell<BwCipherRecord>(
        data,
        `hugo-bw:sheet:cipher:v1:${id}`,
      );
      if (cipher.userId === userId) {
        out.push(cipher);
      }
    }
    return out;
  }

  async upsertCiphers(ciphers: BwCipherRecord[]): Promise<void> {
    for (const cipher of ciphers) {
      const encoded = await this.encodeCell(
        cipher,
        `hugo-bw:sheet:cipher:v1:${cipher.id}`,
      );
      this.rawCiphers.set(cipher.id, encoded);
    }
  }

  async deleteCiphers(userId: string, cipherIds: string[]): Promise<void> {
    for (const id of cipherIds) {
      const data = this.rawCiphers.get(id);
      if (!data) continue;
      const cipher = await this.decodeCell<BwCipherRecord>(
        data,
        `hugo-bw:sheet:cipher:v1:${id}`,
      );
      if (cipher.userId === userId) {
        this.rawCiphers.delete(id);
      }
    }
  }

  async appendAuditLog(entry: BwAuditEntry): Promise<void> {
    this.auditLogs.push(structuredClone(entry));
  }

  async listAuditLogs(limit = 50): Promise<BwAuditEntry[]> {
    return this.auditLogs.slice(-limit).reverse().map((e) => structuredClone(e));
  }
}
