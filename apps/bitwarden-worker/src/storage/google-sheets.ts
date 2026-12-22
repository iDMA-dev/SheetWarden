import { z } from 'zod';
import {
  base64ToBytes,
  bytesToBase64Url,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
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
} from '../types.js';
import { SheetCellLimitError, StorageIntegrityError } from './errors.js';
import { refreshGoogleAccessToken } from './google-drive.js';
import type { BitwardenStorageAdapter } from './interface.js';
import {
  BwCipherRecordSchema,
  BwFolderRecordSchema,
  BwUserRecordSchema,
  parseValidatedRecord,
} from './schemas.js';

const SHEETS_API_BASE = 'https://sheets.googleapis.com/v4/spreadsheets';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SHEETS_SCOPE = 'https://www.googleapis.com/auth/spreadsheets';

export const TAB_USERS = 'BW_Users';
export const TAB_CIPHERS = 'BW_Ciphers';
export const TAB_FOLDERS = 'BW_Folders';
export const TAB_AUDIT = 'BW_AuditLogs';
export const TOMBSTONE_ROW_ID = '__DELETED__';
export const MAX_SHEETS_CELL_CHARS = 50_000;
const DECRYPT_BATCH_SIZE = 40;
const SHEETS_FETCH_TIMEOUT_MS = 15_000;

export type GoogleSheetsBitwardenConfig =
  | {
      authMode?: 'service-account';
      serviceAccountEmail: string;
      privateKeyPem: string;
      spreadsheetId: string;
      kv: KVStore;
      serverEncKey?: ServerEncKeyInput;
      allowPlaintextDev?: boolean;
      fetchImpl?: typeof fetch;
      beforeWriteGuard?: () => Promise<void>;
    }
  | {
      authMode: 'oauth-refresh';
      oauthClientId: string;
      oauthClientSecret: string;
      refreshToken: string;
      userEmail: string;
      spreadsheetId: string;
      kv: KVStore;
      serverEncKey?: ServerEncKeyInput;
      allowPlaintextDev?: boolean;
      fetchImpl?: typeof fetch;
      beforeWriteGuard?: () => Promise<void>;
    };

function pemToDerBytes(pem: string): Uint8Array {
  const normalized = pem.replace(/\\n/g, '\n');
  const body = normalized
    .replace(/-----BEGIN PRIVATE KEY-----/g, '')
    .replace(/-----END PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');
  if (!body) {
    throw new Error('Invalid GOOGLE_PRIVATE_KEY PEM format');
  }
  return base64ToBytes(body);
}

export class GoogleSheetsBitwardenAdapter implements BitwardenStorageAdapter {
  private readonly config: GoogleSheetsBitwardenConfig;
  private readonly spreadsheetId: string;
  private readonly kv: KVStore;
  private readonly serverEncKey?: ServerEncKeyInput;
  private readonly fetchFn: typeof fetch;
  private readonly beforeWriteGuard?: () => Promise<void>;

  constructor(config: GoogleSheetsBitwardenConfig) {
    if (!config.serverEncKey && !config.allowPlaintextDev) {
      throw new StorageIntegrityError(
        'Encryption at rest is required: serverEncKey must be configured',
        'CONFIG_ERROR',
      );
    }
    this.config = config;
    this.spreadsheetId = config.spreadsheetId;
    this.kv = config.kv;
    this.serverEncKey = config.serverEncKey;
    this.beforeWriteGuard = config.beforeWriteGuard;
    const rawFetch = config.fetchImpl;
    this.fetchFn =
      !rawFetch || rawFetch === globalThis.fetch
        ? (input, init) => globalThis.fetch(input, init)
        : (input, init) => rawFetch(input, init);
  }

  public withWriteGuard(guard: () => Promise<void>): GoogleSheetsBitwardenAdapter {
    return new GoogleSheetsBitwardenAdapter({
      ...this.config,
      beforeWriteGuard: guard,
    });
  }

  public getAuthMode(): 'service-account' | 'oauth-refresh' {
    return this.config.authMode === 'oauth-refresh' ? 'oauth-refresh' : 'service-account';
  }

  private async encodeDataCell<T>(
    obj: T,
    aad: string,
    schema: z.ZodType<T>,
  ): Promise<string> {
    const validated = schema.parse(obj);
    const json = JSON.stringify(validated);
    const encoded = this.serverEncKey
      ? await encryptAtRest(this.serverEncKey, json, aad, 'sheet')
      : json;
    if (encoded.length > MAX_SHEETS_CELL_CHARS) {
      throw new SheetCellLimitError(MAX_SHEETS_CELL_CHARS, encoded.length);
    }
    return encoded;
  }

  private async decodeDataCell<T>(
    cell: string,
    aad: string,
    schema: z.ZodType<T>,
    expectedId: string,
  ): Promise<T> {
    let rawJson: string;
    if (this.serverEncKey) {
      if (!isEncryptedEnvelope(cell)) {
        throw new StorageIntegrityError(
          'Plaintext record rejected while at-rest encryption is enabled',
          'PLAINTEXT_REJECTED',
        );
      }
      try {
        rawJson = await decryptAtRest(this.serverEncKey, cell, aad, 'sheet');
      } catch {
        throw new StorageIntegrityError(
          'Sheet cell decryption or AAD/tag verification failed',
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
      rawJson = cell;
    }

    try {
      return parseValidatedRecord(rawJson, schema, expectedId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid record';
      throw new StorageIntegrityError(
        msg,
        msg.includes('ID mismatch') ? 'ID_MISMATCH' : 'SCHEMA_INVALID',
      );
    }
  }

  private async getAccessTokenContext(): Promise<{
    token: string;
    cacheKey: string;
    rawCachedValue: string | null;
  }> {
    if (this.config.authMode === 'oauth-refresh') {
      const normalizedEmail = this.config.userEmail.trim().toLowerCase();
      const [emailHashFull, rtHashFull, contextHash] = await Promise.all([
        sha256Hex(normalizedEmail),
        sha256Hex(this.config.refreshToken),
        sha256Hex(
          `${normalizedEmail}|${this.config.oauthClientId}|${this.spreadsheetId}`,
        ),
      ]);
      const emailHash = emailHashFull.slice(0, 16);
      const rtHint = rtHashFull.slice(0, 16);
      const cacheKey = `bw:google:at:v2:${emailHash}:${contextHash}:${rtHint}`;
      const aad = `hugo-bw:google-at:v2:${emailHash}:${contextHash}:${rtHint}`;
      const cached = await this.kv.get(cacheKey);
      if (cached) {
        if (this.serverEncKey) {
          if (isEncryptedEnvelope(cached)) {
            try {
              const token = await decryptAtRest(this.serverEncKey, cached, aad, 'google-at');
              return { token, cacheKey, rawCachedValue: cached };
            } catch {
              await this.kv.compareAndSwap(cacheKey, cached, null);
            }
          } else {
            // Never accept plaintext cached access tokens when encryption is enabled
            await this.kv.compareAndSwap(cacheKey, cached, null);
          }
        } else if (!isEncryptedEnvelope(cached)) {
          return { token: cached, cacheKey, rawCachedValue: cached };
        }
      }

      const refreshed = await refreshGoogleAccessToken({
        refreshToken: this.config.refreshToken,
        clientId: this.config.oauthClientId,
        clientSecret: this.config.oauthClientSecret,
        fetchImpl: this.fetchFn,
      });
      const ttl = Math.max(300, refreshed.expiresIn - 300);
      const toCache = this.serverEncKey
        ? await encryptAtRest(this.serverEncKey, refreshed.accessToken, aad, 'google-at')
        : refreshed.accessToken;
      await this.kv.put(cacheKey, toCache, { expirationTtl: ttl });
      return { token: refreshed.accessToken, cacheKey, rawCachedValue: toCache };
    }

    // Service Account RS256 JWT
    const contextHash = await sha256Hex(
      `${this.config.serviceAccountEmail.trim().toLowerCase()}|${this.spreadsheetId}`,
    );
    const cacheKey = `bw:google:sa-at:v2:${contextHash}`;
    const aad = `hugo-bw:google-at:v2:sa:${contextHash}`;
    const cached = await this.kv.get(cacheKey);
    if (cached) {
      if (this.serverEncKey) {
        if (isEncryptedEnvelope(cached)) {
          try {
            const token = await decryptAtRest(this.serverEncKey, cached, aad, 'google-at');
            return { token, cacheKey, rawCachedValue: cached };
          } catch {
            await this.kv.compareAndSwap(cacheKey, cached, null);
          }
        } else {
          await this.kv.compareAndSwap(cacheKey, cached, null);
        }
      } else if (!isEncryptedEnvelope(cached)) {
        return { token: cached, cacheKey, rawCachedValue: cached };
      }
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
    const payload = bytesToBase64Url(
      utf8ToBytes(
        JSON.stringify({
          iss: this.config.serviceAccountEmail,
          scope: SHEETS_SCOPE,
          aud: GOOGLE_TOKEN_URL,
          iat: nowSec,
          exp: nowSec + 3600,
        }),
      ),
    );
    const signingInput = `${header}.${payload}`;
    const derBytes = pemToDerBytes(this.config.privateKeyPem);
    const key = await crypto.subtle.importKey(
      'pkcs8',
      toBufferSource(derBytes),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sig = await crypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      key,
      toBufferSource(utf8ToBytes(signingInput)),
    );
    const assertion = `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;

    const resp = await this.fetchFn(GOOGLE_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion,
      }).toString(),
      ...(typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? { signal: AbortSignal.timeout(SHEETS_FETCH_TIMEOUT_MS) }
        : {}),
    });
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Google OAuth2 token error (${resp.status}): ${errText}`);
    }
    const data = (await resp.json()) as { access_token: string; expires_in?: number };
    const ttl = Math.max(300, (data.expires_in ?? 3600) - 600);
    const toCache = this.serverEncKey
      ? await encryptAtRest(this.serverEncKey, data.access_token, aad, 'google-at')
      : data.access_token;
    await this.kv.put(cacheKey, toCache, { expirationTtl: ttl });
    return { token: data.access_token, cacheKey, rawCachedValue: toCache };
  }

  private async sheetsRequest<T>(
    path: string,
    init: RequestInit = {},
    retryOn401 = true,
  ): Promise<T> {
    const authCtx = await this.getAccessTokenContext();
    const url = `${SHEETS_API_BASE}/${encodeURIComponent(this.spreadsheetId)}${path}`;
    const signal =
      init.signal ??
      (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(SHEETS_FETCH_TIMEOUT_MS)
        : undefined);
    const resp = await this.fetchFn(url, {
      ...init,
      ...(signal ? { signal } : {}),
      headers: {
        Authorization: `Bearer ${authCtx.token}`,
        'Content-Type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
    if (resp.status === 401 && retryOn401) {
      if (authCtx.rawCachedValue !== null) {
        await this.kv.compareAndSwap(authCtx.cacheKey, authCtx.rawCachedValue, null);
      } else {
        await this.kv.delete(authCtx.cacheKey);
      }
      const method = (init.method ?? 'GET').toUpperCase();
      if (method !== 'GET' && method !== 'HEAD') {
        await this.beforeWriteGuard?.();
      }
      return this.sheetsRequest<T>(path, init, false);
    }
    if (!resp.ok) {
      const text = await resp.text();
      throw new Error(`Google Sheets API error (${resp.status}): ${text}`);
    }
    return (await resp.json()) as T;
  }

  private async readRange(range: string): Promise<string[][]> {
    const data = await this.sheetsRequest<{ values?: string[][] }>(
      `/values/${encodeURIComponent(range)}`,
    );
    return data.values ?? [];
  }

  private async writeRange(range: string, values: string[][]): Promise<void> {
    await this.beforeWriteGuard?.();
    await this.sheetsRequest(
      `/values/${encodeURIComponent(range)}?valueInputOption=RAW`,
      {
        method: 'PUT',
        body: JSON.stringify({ range, majorDimension: 'ROWS', values }),
      },
    );
  }

  private async appendRows(range: string, values: string[][]): Promise<void> {
    await this.beforeWriteGuard?.();
    await this.sheetsRequest(
      `/values/${encodeURIComponent(range)}:append?valueInputOption=RAW&insertDataOption=INSERT_ROWS`,
      {
        method: 'POST',
        body: JSON.stringify({ range, majorDimension: 'ROWS', values }),
      },
    );
  }

  /**
   * Internal raw helpers used strictly by the explicit offline legacy migration tool.
   */
  public async readRawRowsForMigration(range: string): Promise<string[][]> {
    return this.readRange(range);
  }

  public async batchUpdateValuesForMigration(
    data: Array<{ range: string; values: string[][] }>,
  ): Promise<void> {
    if (data.length === 0) return;
    await this.beforeWriteGuard?.();
    await this.sheetsRequest('/values:batchUpdate', {
      method: 'POST',
      body: JSON.stringify({
        valueInputOption: 'RAW',
        data,
      }),
    });
  }

  private async getSheetIds(): Promise<Map<string, number>> {
    const meta = await this.sheetsRequest<{
      sheets?: Array<{ properties?: { sheetId?: number; title?: string } }>;
    }>('?fields=sheets.properties(sheetId,title)');
    const map = new Map<string, number>();
    for (const s of meta.sheets ?? []) {
      const title = s.properties?.title;
      const sheetId = s.properties?.sheetId;
      if (title !== undefined && sheetId !== undefined) {
        map.set(title, sheetId);
      }
    }
    return map;
  }

  async ensureSchema(): Promise<void> {
    const existing = await this.getSheetIds();
    const required = [TAB_USERS, TAB_CIPHERS, TAB_FOLDERS, TAB_AUDIT];
    const missing = required.filter((t) => !existing.has(t));
    if (missing.length > 0) {
      await this.sheetsRequest(':batchUpdate', {
        method: 'POST',
        body: JSON.stringify({
          requests: missing.map((title) => ({ addSheet: { properties: { title } } })),
        }),
      });
    }

    const [uHdr, cHdr, fHdr, aHdr] = await Promise.all([
      this.readRange(`${TAB_USERS}!A1:C1`),
      this.readRange(`${TAB_CIPHERS}!A1:D1`),
      this.readRange(`${TAB_FOLDERS}!A1:C1`),
      this.readRange(`${TAB_AUDIT}!A1:F1`),
    ]);

    const headerUpdates: Array<{ range: string; values: string[][] }> = [];
    if (uHdr.length === 0) {
      headerUpdates.push({
        range: `${TAB_USERS}!A1:C1`,
        values: [['id', 'updated_at', 'data_json']],
      });
    }
    if (cHdr.length === 0) {
      headerUpdates.push({
        range: `${TAB_CIPHERS}!A1:D1`,
        values: [['id', 'revision_date', 'deleted_date', 'data_json']],
      });
    }
    if (fHdr.length === 0) {
      headerUpdates.push({
        range: `${TAB_FOLDERS}!A1:C1`,
        values: [['id', 'revision_date', 'data_json']],
      });
    }
    if (aHdr.length === 0) {
      headerUpdates.push({
        range: `${TAB_AUDIT}!A1:F1`,
        values: [['timestamp', 'event', 'device_id', 'ip_hash', 'status', 'detail']],
      });
    }
    if (headerUpdates.length > 0) {
      await this.beforeWriteGuard?.();
      await this.sheetsRequest('/values:batchUpdate', {
        method: 'POST',
        body: JSON.stringify({
          valueInputOption: 'RAW',
          data: headerUpdates,
        }),
      });
    }
  }

  private assertUniqueColumnIds(rows: string[][], tabName: string): Map<string, number> {
    const map = new Map<string, number>();
    rows.forEach((row, idx) => {
      const id = row[0];
      if (!id || id === TOMBSTONE_ROW_ID) return;
      if (map.has(id)) {
        throw new StorageIntegrityError(
          `Duplicate record ID '${id}' detected in ${tabName}`,
          'DUPLICATE_ID',
        );
      }
      map.set(id, idx + 2);
    });
    return map;
  }

  async getUserByEmail(email: string): Promise<BwUserRecord | null> {
    const normalized = email.trim().toLowerCase();
    const rows = await this.readRange(`${TAB_USERS}!A2:C`);
    const seenIds = new Set<string>();
    let matched: BwUserRecord | null = null;

    for (const row of rows) {
      const rowId = row[0];
      const cell = row[2];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Users', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate user ID '${rowId}' in BW_Users`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);

      const user = await this.decodeDataCell(
        cell,
        `hugo-bw:sheet:user:v1:${rowId}`,
        BwUserRecordSchema,
        rowId,
      );
      if (user.email.trim().toLowerCase() === normalized) {
        if (matched) {
          throw new StorageIntegrityError(
            'Duplicate user email detected in BW_Users',
            'DUPLICATE_EMAIL',
          );
        }
        matched = user;
      }
    }
    return matched;
  }

  async getUserById(userId: string): Promise<BwUserRecord | null> {
    const rows = await this.readRange(`${TAB_USERS}!A2:C`);
    const seenIds = new Set<string>();
    let foundRow: string[] | undefined;

    for (const row of rows) {
      const rowId = row[0];
      if (!rowId || rowId === TOMBSTONE_ROW_ID) continue;
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate user ID '${rowId}' in BW_Users`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      if (rowId === userId) {
        foundRow = row;
      }
    }

    if (!foundRow) return null;
    if (!foundRow[2]) {
      throw new StorageIntegrityError('Malformed row in BW_Users', 'SCHEMA_INVALID');
    }
    return this.decodeDataCell(
      foundRow[2],
      `hugo-bw:sheet:user:v1:${foundRow[0]!}`,
      BwUserRecordSchema,
      userId,
    );
  }

  async saveUser(user: BwUserRecord): Promise<void> {
    const normalizedUser: BwUserRecord = {
      ...user,
      email: user.email.trim().toLowerCase(),
    };
    const rows = await this.readRange(`${TAB_USERS}!A2:A`);
    const rowMap = this.assertUniqueColumnIds(rows, TAB_USERS);
    const existingRow = rowMap.get(normalizedUser.id);
    const dataCell = await this.encodeDataCell(
      normalizedUser,
      `hugo-bw:sheet:user:v1:${normalizedUser.id}`,
      BwUserRecordSchema,
    );
    const rowValues = [[normalizedUser.id, normalizedUser.updatedAt, dataCell]];
    if (existingRow !== undefined) {
      await this.writeRange(`${TAB_USERS}!A${existingRow}:C${existingRow}`, rowValues);
    } else {
      await this.appendRows(`${TAB_USERS}!A:C`, rowValues);
    }
  }

  async listFolders(userId: string): Promise<BwFolderRecord[]> {
    const rows = await this.readRange(`${TAB_FOLDERS}!A2:C`);
    const seenIds = new Set<string>();
    const pending: Array<{ rowId: string; cell: string }> = [];

    for (const row of rows) {
      const rowId = row[0];
      const cell = row[2];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Folders', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate folder ID '${rowId}' in BW_Folders`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      pending.push({ rowId, cell });
    }

    const out: BwFolderRecord[] = [];
    for (let i = 0; i < pending.length; i += DECRYPT_BATCH_SIZE) {
      const decoded = await Promise.all(
        pending.slice(i, i + DECRYPT_BATCH_SIZE).map((item) =>
          this.decodeDataCell(
            item.cell,
            `hugo-bw:sheet:folder:v1:${item.rowId}`,
            BwFolderRecordSchema,
            item.rowId,
          ),
        ),
      );
      for (const folder of decoded) {
        if (folder.userId === userId) {
          out.push(folder);
        }
      }
    }
    return out;
  }

  async getFolderById(userId: string, folderId: string): Promise<BwFolderRecord | null> {
    const rows = await this.readRange(`${TAB_FOLDERS}!A2:C`);
    const seenIds = new Set<string>();
    let foundRow: string[] | undefined;

    for (const row of rows) {
      const rowId = row[0];
      const cell = row[2];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Folders', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate folder ID '${rowId}' in BW_Folders`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      if (rowId === folderId) {
        foundRow = row;
      }
    }
    if (!foundRow || !foundRow[2]) return null;
    const folder = await this.decodeDataCell(
      foundRow[2],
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
    if (folders.length === 0) return;
    const existingRows = await this.readRange(`${TAB_FOLDERS}!A2:A`);
    const rowMap = this.assertUniqueColumnIds(existingRows, TAB_FOLDERS);

    const updates: Array<{ range: string; values: string[][] }> = [];
    const appends: string[][] = [];

    for (const folder of folders) {
      const dataCell = await this.encodeDataCell(
        folder,
        `hugo-bw:sheet:folder:v1:${folder.id}`,
        BwFolderRecordSchema,
      );
      const rowData = [folder.id, folder.revisionDate, dataCell];
      const existingRow = rowMap.get(folder.id);
      if (existingRow !== undefined) {
        updates.push({
          range: `${TAB_FOLDERS}!A${existingRow}:C${existingRow}`,
          values: [rowData],
        });
      } else {
        appends.push(rowData);
      }
    }

    if (updates.length > 0) {
      await this.beforeWriteGuard?.();
      await this.sheetsRequest('/values:batchUpdate', {
        method: 'POST',
        body: JSON.stringify({
          valueInputOption: 'RAW',
          data: updates,
        }),
      });
    }
    if (appends.length > 0) {
      await this.appendRows(`${TAB_FOLDERS}!A:C`, appends);
    }
  }

  async deleteFolder(userId: string, folderId: string): Promise<void> {
    await this.deleteFolders(userId, [folderId]);
  }

  async deleteFolders(userId: string, folderIds: string[]): Promise<void> {
    if (folderIds.length === 0) return;
    const targetSet = new Set(folderIds);
    const rows = await this.readRange(`${TAB_FOLDERS}!A2:C`);
    const seenIds = new Set<string>();
    const matches: Array<{ rowId: string; sheetRow: number; cell: string }> = [];

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i]!;
      const rowId = row[0];
      const cell = row[2];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Folders', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate folder ID '${rowId}' in BW_Folders`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      if (targetSet.has(rowId)) {
        matches.push({ rowId, sheetRow: i + 2, cell });
      }
    }

    const sheetRows: number[] = [];
    for (let i = 0; i < matches.length; i += DECRYPT_BATCH_SIZE) {
      const batch = matches.slice(i, i + DECRYPT_BATCH_SIZE);
      const decoded = await Promise.all(
        batch.map((m) =>
          this.decodeDataCell(
            m.cell,
            `hugo-bw:sheet:folder:v1:${m.rowId}`,
            BwFolderRecordSchema,
            m.rowId,
          ),
        ),
      );
      decoded.forEach((folder, idx) => {
        if (folder.userId === userId) {
          sheetRows.push(batch[idx]!.sheetRow);
        }
      });
    }

    if (sheetRows.length > 0) {
      await this.tombstoneSheetRows(TAB_FOLDERS, sheetRows);
    }
  }

  public getSpreadsheetId(): string {
    return this.spreadsheetId;
  }

  async listCiphers(userId: string): Promise<BwCipherRecord[]> {
    const rows = await this.readRange(`${TAB_CIPHERS}!A2:D`);
    const seenIds = new Set<string>();
    const pending: Array<{ rowId: string; cell: string }> = [];

    for (const row of rows) {
      const rowId = row[0];
      const cell = row[3];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Ciphers', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate cipher ID '${rowId}' in BW_Ciphers`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      pending.push({ rowId, cell });
    }

    const out: BwCipherRecord[] = [];
    for (let i = 0; i < pending.length; i += DECRYPT_BATCH_SIZE) {
      const decoded = await Promise.all(
        pending.slice(i, i + DECRYPT_BATCH_SIZE).map((item) =>
          this.decodeDataCell(
            item.cell,
            `hugo-bw:sheet:cipher:v1:${item.rowId}`,
            BwCipherRecordSchema,
            item.rowId,
          ),
        ),
      );
      for (const cipher of decoded) {
        if (cipher.userId === userId) {
          out.push(cipher);
        }
      }
    }
    return out;
  }

  async getCipherById(userId: string, cipherId: string): Promise<BwCipherRecord | null> {
    const rows = await this.readRange(`${TAB_CIPHERS}!A2:D`);
    const seenIds = new Set<string>();
    let foundRow: string[] | undefined;

    for (const row of rows) {
      const rowId = row[0];
      const cell = row[3];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Ciphers', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate cipher ID '${rowId}' in BW_Ciphers`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      if (rowId === cipherId) {
        foundRow = row;
      }
    }

    if (!foundRow || !foundRow[3]) return null;
    const cipher = await this.decodeDataCell(
      foundRow[3],
      `hugo-bw:sheet:cipher:v1:${cipherId}`,
      BwCipherRecordSchema,
      cipherId,
    );
    return cipher.userId === userId ? cipher : null;
  }

  async upsertCiphers(ciphers: BwCipherRecord[]): Promise<void> {
    if (ciphers.length === 0) return;
    const existingRows = await this.readRange(`${TAB_CIPHERS}!A2:A`);
    const rowMap = this.assertUniqueColumnIds(existingRows, TAB_CIPHERS);

    const updates: Array<{ range: string; values: string[][] }> = [];
    const appends: string[][] = [];

    for (const cipher of ciphers) {
      const dataCell = await this.encodeDataCell(
        cipher,
        `hugo-bw:sheet:cipher:v1:${cipher.id}`,
        BwCipherRecordSchema,
      );
      const rowData = [
        cipher.id,
        cipher.revisionDate,
        cipher.deletedDate ?? '',
        dataCell,
      ];
      const existingRow = rowMap.get(cipher.id);
      if (existingRow !== undefined) {
        updates.push({
          range: `${TAB_CIPHERS}!A${existingRow}:D${existingRow}`,
          values: [rowData],
        });
      } else {
        appends.push(rowData);
      }
    }

    if (updates.length > 0) {
      await this.beforeWriteGuard?.();
      await this.sheetsRequest('/values:batchUpdate', {
        method: 'POST',
        body: JSON.stringify({
          valueInputOption: 'RAW',
          data: updates,
        }),
      });
    }
    if (appends.length > 0) {
      await this.appendRows(`${TAB_CIPHERS}!A:D`, appends);
    }
  }

  async deleteCiphers(userId: string, cipherIds: string[]): Promise<void> {
    if (cipherIds.length === 0) return;
    const targetSet = new Set(cipherIds);
    const rows = await this.readRange(`${TAB_CIPHERS}!A2:D`);
    const seenIds = new Set<string>();
    const matches: Array<{ rowId: string; sheetRow: number; cell: string }> = [];

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i]!;
      const rowId = row[0];
      const cell = row[3];
      if (rowId === TOMBSTONE_ROW_ID) continue;
      if (!rowId && !cell) continue;
      if (!rowId || !cell) {
        throw new StorageIntegrityError('Malformed row in BW_Ciphers', 'SCHEMA_INVALID');
      }
      if (seenIds.has(rowId)) {
        throw new StorageIntegrityError(
          `Duplicate cipher ID '${rowId}' in BW_Ciphers`,
          'DUPLICATE_ID',
        );
      }
      seenIds.add(rowId);
      if (targetSet.has(rowId)) {
        matches.push({ rowId, sheetRow: i + 2, cell });
      }
    }

    const sheetRows: number[] = [];
    for (let i = 0; i < matches.length; i += DECRYPT_BATCH_SIZE) {
      const batch = matches.slice(i, i + DECRYPT_BATCH_SIZE);
      const decoded = await Promise.all(
        batch.map((m) =>
          this.decodeDataCell(
            m.cell,
            `hugo-bw:sheet:cipher:v1:${m.rowId}`,
            BwCipherRecordSchema,
            m.rowId,
          ),
        ),
      );
      decoded.forEach((cipher, idx) => {
        if (cipher.userId === userId) {
          sheetRows.push(batch[idx]!.sheetRow);
        }
      });
    }

    if (sheetRows.length > 0) {
      await this.tombstoneSheetRows(TAB_CIPHERS, sheetRows);
    }
  }

  /**
   * Tombstones matching rows in place (`__DELETED__`) instead of shifting row indices with
   * `deleteDimension`, preventing concurrent inserts/updates from targeting shifted rows.
   */
  private async tombstoneSheetRows(tabName: string, sheetRows: number[]): Promise<void> {
    if (sheetRows.length === 0) return;

    const lastCol = tabName === TAB_CIPHERS ? 'D' : 'C';
    const tombstoneValues =
      tabName === TAB_CIPHERS
        ? [[TOMBSTONE_ROW_ID, '', '', '']]
        : [[TOMBSTONE_ROW_ID, '', '']];

    await this.beforeWriteGuard?.();
    await this.sheetsRequest('/values:batchUpdate', {
      method: 'POST',
      body: JSON.stringify({
        valueInputOption: 'RAW',
        data: sheetRows.map((sheetRow) => ({
          range: `${tabName}!A${sheetRow}:${lastCol}${sheetRow}`,
          values: tombstoneValues,
        })),
      }),
    });
  }

  async appendAuditLog(entry: BwAuditEntry): Promise<void> {
    await this.appendRows(`${TAB_AUDIT}!A:F`, [
      [
        entry.timestamp,
        entry.event,
        entry.deviceId,
        entry.ipHash,
        entry.status,
        entry.detail ?? '',
      ],
    ]);
  }

  async listAuditLogs(limit = 50): Promise<BwAuditEntry[]> {
    const rows = await this.readRange(`${TAB_AUDIT}!A2:F`);
    const out: BwAuditEntry[] = [];
    for (const row of rows.slice(-limit).reverse()) {
      if (!row[0] || !row[1]) continue;
      out.push({
        timestamp: row[0],
        event: row[1],
        deviceId: row[2] ?? '',
        ipHash: row[3] ?? '',
        status: (row[4] as BwAuditEntry['status']) ?? 'SUCCESS',
        detail: row[5] || undefined,
      });
    }
    return out;
  }
}
