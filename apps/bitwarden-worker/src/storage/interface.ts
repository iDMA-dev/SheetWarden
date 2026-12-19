import type {
  BwAuditEntry,
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
} from '../types.js';

export interface BitwardenStorageAdapter {
  getSpreadsheetId?(): string;
  ensureSchema(): Promise<void>;
  getUserByEmail(email: string): Promise<BwUserRecord | null>;
  getUserById(userId: string): Promise<BwUserRecord | null>;
  saveUser(user: BwUserRecord): Promise<void>;
  listFolders(userId: string): Promise<BwFolderRecord[]>;
  upsertFolder(folder: BwFolderRecord): Promise<void>;
  upsertFolders(folders: BwFolderRecord[]): Promise<void>;
  deleteFolder(userId: string, folderId: string): Promise<void>;
  deleteFolders(userId: string, folderIds: string[]): Promise<void>;
  listCiphers(userId: string): Promise<BwCipherRecord[]>;
  upsertCiphers(ciphers: BwCipherRecord[]): Promise<void>;
  deleteCiphers(userId: string, cipherIds: string[]): Promise<void>;
  appendAuditLog(entry: BwAuditEntry): Promise<void>;
  listAuditLogs(limit?: number): Promise<BwAuditEntry[]>;
}
