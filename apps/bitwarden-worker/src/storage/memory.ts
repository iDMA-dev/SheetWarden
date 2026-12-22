import { z } from 'zod';
import {
  decryptAtRest,
  encryptAtRest,
  isEncryptedEnvelope,
  sha256Hex,
  type ServerEncKeyInput,
} from '../security/crypto.js';
import type {
  BwAuditEntry,
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
  KVStore,
  RateLimitStateResult,
  SecurityAuditChainInput,
  SecurityAuditChainRecord,
} from '../types.js';
import { StorageIntegrityError } from './errors.js';
import type { BitwardenStorageAdapter } from './interface.js';
import {
  BwCipherRecordSchema,
  BwFolderRecordSchema,
  BwUserRecordSchema,
  parseValidatedRecord,
} from './schemas.js';

interface KvEntry {
  value: string;
  expiresAt?: number;
}

export class MemoryKVStore implements KVStore {
  private readonly store = new Map<string, KvEntry>();
  private readonly rateLimits = new Map<string, RateLimitStateResult>();
  public readonly auditChain: SecurityAuditChainRecord[] = [];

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
    if (existing.value !== expectedValue) {
      return false;
    }
    if (nextValue === null) {
      this.store.delete(key);
      return true;
    }
    const expiresAt =
      options?.expirationTtl !== undefined ? now + options.expirationTtl * 1000 : undefined;
    this.store.set(key, { value: nextValue, expiresAt });
    return true;
  }

  async consumeOnce(key: string): Promise<string | null> {
    const now = Date.now();
    const existing = this.store.get(key);
    if (!existing) return null;
    this.store.delete(key);
    if (existing.expiresAt !== undefined && now >= existing.expiresAt) {
      return null;
    }
    return existing.value;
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

  async appendAuditChain(entry: SecurityAuditChainInput): Promise<void> {
    const last = this.auditChain[this.auditChain.length - 1];
    const prevHash = last?.entryHash ?? 'GENESIS';
    const payload = JSON.stringify([
      prevHash,
      entry.timestamp,
      entry.event,
      entry.subjectHash,
      entry.deviceId,
      entry.ipHash,
      entry.status,
      entry.detail ?? '',
    ]);
    const entryHash = await sha256Hex(payload);
    this.auditChain.push({
      ...structuredClone(entry),
      id: this.auditChain.length + 1,
      prevHash,
      entryHash,
    });
  }

  async listAuditChain(
    limit = 50,
    options?: { subjectHash?: string },
  ): Promise<SecurityAuditChainRecord[]> {
    const filtered = options?.subjectHash
      ? this.auditChain.filter((e) => e.subjectHash === options.subjectHash)
      : this.auditChain;
    return filtered.slice(-limit).reverse().map((e) => structuredClone(e));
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
  private readonly serverEncKey?: ServerEncKeyInput;

  constructor(
    serverEncKey?: ServerEncKeyInput,
    options: { allowPlaintextDev?: boolean } = {},
  ) {
    if (!serverEncKey && !options.allowPlaintextDev) {
      throw new StorageIntegrityError(
        'MemoryBitwardenStorage requires serverEncKey unless allowPlaintextDev=true',
        'CONFIG_ERROR',
      );
    }
    this.serverEncKey = serverEncKey;
  }

  private async encodeCell<T>(
    obj: T,
    aad: string,
    schema: z.ZodType<T>,
  ): Promise<string> {
    const validated = schema.parse(obj);
    const json = JSON.stringify(validated);
    if (!this.serverEncKey) return json;
    return encryptAtRest(this.serverEncKey, json, aad, 'sheet');
  }

  private async decodeCell<T>(
    cell: string,
    aad: string,
    schema: z.ZodType<T>,
    expectedId: string,
  ): Promise<T> {
    let raw: string;
    if (this.serverEncKey) {
      if (!isEncryptedEnvelope(cell)) {
        throw new StorageIntegrityError(
          'Plaintext record rejected while at-rest encryption is enabled',
          'PLAINTEXT_REJECTED',
        );
      }
      try {
        raw = await decryptAtRest(this.serverEncKey, cell, aad, 'sheet');
      } catch {
        throw new StorageIntegrityError(
          'Memory storage decryption or AAD/tag verification failed',
          'DECRYPT_FAILED',
        );
      }
    } else {
      if (isEncryptedEnvelope(cell)) {
        throw new StorageIntegrityError(
          'Encrypted record cannot be decoded without serverEncKey',
          'CONFIG_ERROR',
        );
      }
      raw = cell;
    }

    try {
      return parseValidatedRecord(raw, schema, expectedId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid record';
      throw new StorageIntegrityError(
        msg,
        msg.includes('ID mismatch') ? 'ID_MISMATCH' : 'SCHEMA_INVALID',
      );
    }
  }

  async ensureSchema(): Promise<void> {
    // No-op in memory
  }

  async getUserByEmail(email: string): Promise<BwUserRecord | null> {
    const normalized = email.trim().toLowerCase();
    let matched: BwUserRecord | null = null;
    for (const [id, data] of this.rawUsers.entries()) {
      const user = await this.decodeCell(
        data,
        `hugo-bw:sheet:user:v1:${id}`,
        BwUserRecordSchema,
        id,
      );
      if (user.email.trim().toLowerCase() === normalized) {
        if (matched) {
          throw new StorageIntegrityError('Duplicate user email detected', 'DUPLICATE_EMAIL');
        }
        matched = user;
      }
    }
    return matched;
  }

  async getUserById(userId: string): Promise<BwUserRecord | null> {
    const data = this.rawUsers.get(userId);
    if (!data) return null;
    return this.decodeCell(
      data,
      `hugo-bw:sheet:user:v1:${userId}`,
      BwUserRecordSchema,
      userId,
    );
  }

  async saveUser(user: BwUserRecord): Promise<void> {
    const normalized: BwUserRecord = {
      ...user,
      email: user.email.trim().toLowerCase(),
    };
    const encoded = await this.encodeCell(
      normalized,
      `hugo-bw:sheet:user:v1:${normalized.id}`,
      BwUserRecordSchema,
    );
    this.rawUsers.set(normalized.id, encoded);
  }

  async listFolders(userId: string): Promise<BwFolderRecord[]> {
    const out: BwFolderRecord[] = [];
    for (const [id, data] of this.rawFolders.entries()) {
      const folder = await this.decodeCell(
        data,
        `hugo-bw:sheet:folder:v1:${id}`,
        BwFolderRecordSchema,
        id,
      );
      if (folder.userId === userId) {
        out.push(folder);
      }
    }
    return out;
  }

  async getFolderById(userId: string, folderId: string): Promise<BwFolderRecord | null> {
    const data = this.rawFolders.get(folderId);
    if (!data) return null;
    const folder = await this.decodeCell(
      data,
      `hugo-bw:sheet:folder:v1:${folderId}`,
      BwFolderRecordSchema,
      folderId,
    );
    return folder.userId === userId ? folder : null;
  }

  async upsertFolder(folder: BwFolderRecord): Promise<void> {
    await this.upsertFolders([folder]);
  }

  async upsertFolders(folders: BwFolderRecord[]): Promise<void> {
    for (const folder of folders) {
      const encoded = await this.encodeCell(
        folder,
        `hugo-bw:sheet:folder:v1:${folder.id}`,
        BwFolderRecordSchema,
      );
      this.rawFolders.set(folder.id, encoded);
    }
  }

  async deleteFolder(userId: string, folderId: string): Promise<void> {
    await this.deleteFolders(userId, [folderId]);
  }

  async deleteFolders(userId: string, folderIds: string[]): Promise<void> {
    for (const folderId of folderIds) {
      const data = this.rawFolders.get(folderId);
      if (!data) continue;
      const folder = await this.decodeCell(
        data,
        `hugo-bw:sheet:folder:v1:${folderId}`,
        BwFolderRecordSchema,
        folderId,
      );
      if (folder.userId === userId) {
        this.rawFolders.delete(folderId);
      }
    }
  }

  async listCiphers(userId: string): Promise<BwCipherRecord[]> {
    const out: BwCipherRecord[] = [];
    for (const [id, data] of this.rawCiphers.entries()) {
      const cipher = await this.decodeCell(
        data,
        `hugo-bw:sheet:cipher:v1:${id}`,
        BwCipherRecordSchema,
        id,
      );
      if (cipher.userId === userId) {
        out.push(cipher);
      }
    }
    return out;
  }

  async getCipherById(userId: string, cipherId: string): Promise<BwCipherRecord | null> {
    const data = this.rawCiphers.get(cipherId);
    if (!data) return null;
    const cipher = await this.decodeCell(
      data,
      `hugo-bw:sheet:cipher:v1:${cipherId}`,
      BwCipherRecordSchema,
      cipherId,
    );
    return cipher.userId === userId ? cipher : null;
  }

  async upsertCiphers(ciphers: BwCipherRecord[]): Promise<void> {
    for (const cipher of ciphers) {
      const encoded = await this.encodeCell(
        cipher,
        `hugo-bw:sheet:cipher:v1:${cipher.id}`,
        BwCipherRecordSchema,
      );
      this.rawCiphers.set(cipher.id, encoded);
    }
  }

  async deleteCiphers(userId: string, cipherIds: string[]): Promise<void> {
    for (const id of cipherIds) {
      const data = this.rawCiphers.get(id);
      if (!data) continue;
      const cipher = await this.decodeCell(
        data,
        `hugo-bw:sheet:cipher:v1:${id}`,
        BwCipherRecordSchema,
        id,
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
