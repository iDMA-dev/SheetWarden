import type {
  BwAuditEntry,
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
} from '../types.js';

export interface BitwardenStorageAdapter {
  getSpreadsheetId?(): string;
  getAuthMode?(): 'service-account' | 'oauth-refresh';
  ensureSchema(): Promise<void>;
  getUserByEmail(email: string): Promise<BwUserRecord | null>;
  getUserById(userId: string): Promise<BwUserRecord | null>;
  saveUser(user: BwUserRecord): Promise<void>;
  listFolders(userId: string): Promise<BwFolderRecord[]>;
  getFolderById(userId: string, folderId: string): Promise<BwFolderRecord | null>;
  upsertFolder(folder: BwFolderRecord): Promise<void>;
  upsertFolders(folders: BwFolderRecord[]): Promise<void>;
  deleteFolder(userId: string, folderId: string): Promise<void>;
  deleteFolders(userId: string, folderIds: string[]): Promise<void>;
  listCiphers(userId: string): Promise<BwCipherRecord[]>;
  getCipherById(userId: string, cipherId: string): Promise<BwCipherRecord | null>;
  upsertCiphers(ciphers: BwCipherRecord[]): Promise<void>;
  deleteCiphers(userId: string, cipherIds: string[]): Promise<void>;
  appendAuditLog(entry: BwAuditEntry): Promise<void>;
  listAuditLogs(limit?: number): Promise<BwAuditEntry[]>;
}
