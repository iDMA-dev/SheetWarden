import {
  base64ToBytes,
  bytesToBase64Url,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
import { decryptAtRest, encryptAtRest } from '../security/crypto.js';
import type {
  BwAuditEntry,
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
  KVStore,
} from '../types.js';
import { refreshGoogleAccessToken } from './google-drive.js';
import type { BitwardenStorageAdapter } from './interface.js';

const SHEETS_API_BASE = 'https://sheets.googleapis.com/v4/spreadsheets';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SHEETS_SCOPE = 'https://www.googleapis.com/auth/spreadsheets';

const TAB_USERS = 'BW_Users';
const TAB_CIPHERS = 'BW_Ciphers';
const TAB_FOLDERS = 'BW_Folders';
const TAB_AUDIT = 'BW_AuditLogs';

export type GoogleSheetsBitwardenConfig =
  | {
      authMode?: 'service-account';
      serviceAccountEmail: string;
      privateKeyPem: string;
      spreadsheetId: string;
      kv: KVStore;
      serverEncKey?: string;
      fetchImpl?: typeof fetch;
    }
  | {
      authMode: 'oauth-refresh';
      oauthClientId: string;
      oauthClientSecret: string;
      refreshToken: string;
      userEmail: string;
      spreadsheetId: string;
      kv: KVStore;
      serverEncKey?: string;
      fetchImpl?: typeof fetch;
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
  private readonly serverEncKey?: string;
  private readonly fetchFn: typeof fetch;

  constructor(config: GoogleSheetsBitwardenConfig) {
    this.config = config;
    this.spreadsheetId = config.spreadsheetId;
    this.kv = config.kv;
    this.serverEncKey = config.serverEncKey;
    const rawFetch = config.fetchImpl;
    this.fetchFn =
      !rawFetch || rawFetch === globalThis.fetch
        ? (input, init) => globalThis.fetch(input, init)
        : (input, init) => rawFetch(input, init);
  }

  private async encodeDataCell(obj: unknown, aad: string): Promise<string> {
    const json = JSON.stringify(obj);
    if (!this.serverEncKey) return json;
    return encryptAtRest(this.serverEncKey, json, aad);
  }

  private async decodeDataCell<T>(cell: string, aad: string): Promise<T> {
    const json =
      cell.startsWith('v1.gcm.') && this.serverEncKey
        ? await decryptAtRest(this.serverEncKey, cell, aad)
        : cell;
    return JSON.parse(json) as T;
  }

  private async getAccessToken(): Promise<string> {
    if (this.config.authMode === 'oauth-refresh') {
      const cacheKey = `bw:google:at:${this.config.userEmail}`;
      const cached = await this.kv.get(cacheKey);
      if (cached) {
        if (cached.startsWith('v1.gcm.') && this.serverEncKey) {
          try {
            return await decryptAtRest(
              this.serverEncKey,
              cached,
              `hugo-bw:google-at:v1:${this.config.userEmail}`,
            );
          } catch {
            // Fall through to refresh
          }
        } else if (!cached.startsWith('v1.gcm.')) {
          return cached;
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
        ? await encryptAtRest(
            this.serverEncKey,
            refreshed.accessToken,
            `hugo-bw:google-at:v1:${this.config.userEmail}`,
          )
        : refreshed.accessToken;
      await this.kv.put(cacheKey, toCache, { expirationTtl: ttl });
      return refreshed.accessToken;
    }

    // Service Account RS256 JWT
    const cacheKey = `bw:google:oauth_token:${this.spreadsheetId}`;
    const cached = await this.kv.get(cacheKey);
    if (cached) return cached;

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
    });
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Google OAuth2 token error (${resp.status}): ${errText}`);
    }
    const data = (await resp.json()) as { access_token: string; expires_in?: number };
    const ttl = Math.max(300, (data.expires_in ?? 3600) - 600);
    await this.kv.put(cacheKey, data.access_token, { expirationTtl: ttl });
    return data.access_token;
  }

  private async sheetsRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
    const token = await this.getAccessToken();
    const url = `${SHEETS_API_BASE}/${encodeURIComponent(this.spreadsheetId)}${path}`;
    const resp = await this.fetchFn(url, {
      ...init,
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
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
    await this.sheetsRequest(
      `/values/${encodeURIComponent(range)}?valueInputOption=RAW`,
      {
        method: 'PUT',
        body: JSON.stringify({ range, majorDimension: 'ROWS', values }),
      },
    );
  }

  private async appendRows(range: string, values: string[][]): Promise<void> {
    await this.sheetsRequest(
      `/values/${encodeURIComponent(range)}:append?valueInputOption=RAW&insertDataOption=INSERT_ROWS`,
      {
        method: 'POST',
        body: JSON.stringify({ range, majorDimension: 'ROWS', values }),
      },
    );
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

    if ((await this.readRange(`${TAB_USERS}!A1:C1`)).length === 0) {
      await this.writeRange(`${TAB_USERS}!A1:C1`, [['id', 'updated_at', 'data_json']]);
    }
    if ((await this.readRange(`${TAB_CIPHERS}!A1:D1`)).length === 0) {
      await this.writeRange(`${TAB_CIPHERS}!A1:D1`, [
        ['id', 'revision_date', 'deleted_date', 'data_json'],
      ]);
    }
    if ((await this.readRange(`${TAB_FOLDERS}!A1:C1`)).length === 0) {
      await this.writeRange(`${TAB_FOLDERS}!A1:C1`, [
        ['id', 'revision_date', 'data_json'],
      ]);
    }
    if ((await this.readRange(`${TAB_AUDIT}!A1:F1`)).length === 0) {
      await this.writeRange(`${TAB_AUDIT}!A1:F1`, [
        ['timestamp', 'event', 'device_id', 'ip_hash', 'status', 'detail'],
      ]);
    }
  }

  async getUserByEmail(email: string): Promise<BwUserRecord | null> {
    const normalized = email.trim().toLowerCase();
    const rows = await this.readRange(`${TAB_USERS}!A2:C`);
    for (const row of rows) {
      if (!row[0] || !row[2]) continue;
      const user = await this.decodeDataCell<BwUserRecord>(
        row[2],
        `hugo-bw:sheet:user:v1:${row[0]}`,
      );
      if (user.email === normalized) return user;
    }
    return null;
  }

  async getUserById(userId: string): Promise<BwUserRecord | null> {
    const rows = await this.readRange(`${TAB_USERS}!A2:C`);
    const found = rows.find((r) => r[0] === userId && r[2]);
    if (!found) return null;
    return this.decodeDataCell<BwUserRecord>(
      found[2]!,
      `hugo-bw:sheet:user:v1:${found[0]!}`,
    );
  }

  async saveUser(user: BwUserRecord): Promise<void> {
    const rows = await this.readRange(`${TAB_USERS}!A2:A`);
    const rowIdx = rows.findIndex((r) => r[0] === user.id);
    const dataCell = await this.encodeDataCell(
      user,
      `hugo-bw:sheet:user:v1:${user.id}`,
    );
    const rowValues = [[user.id, user.updatedAt, dataCell]];
    if (rowIdx >= 0) {
      const sheetRow = rowIdx + 2;
      await this.writeRange(`${TAB_USERS}!A${sheetRow}:C${sheetRow}`, rowValues);
    } else {
      await this.appendRows(`${TAB_USERS}!A:C`, rowValues);
    }
  }

  async listFolders(userId: string): Promise<BwFolderRecord[]> {
    const rows = await this.readRange(`${TAB_FOLDERS}!A2:C`);
    const out: BwFolderRecord[] = [];
    for (const row of rows) {
      if (!row[0] || !row[2]) continue;
      const folder = await this.decodeDataCell<BwFolderRecord>(
        row[2],
        `hugo-bw:sheet:folder:v1:${row[0]}`,
      );
      if (folder.userId === userId) {
        out.push(folder);
      }
    }
    return out;
  }

  async upsertFolder(folder: BwFolderRecord): Promise<void> {
    const rows = await this.readRange(`${TAB_FOLDERS}!A2:A`);
    const rowIdx = rows.findIndex((r) => r[0] === folder.id);
    const dataCell = await this.encodeDataCell(
      folder,
      `hugo-bw:sheet:folder:v1:${folder.id}`,
    );
    const rowValues = [[folder.id, folder.revisionDate, dataCell]];
    if (rowIdx >= 0) {
      const sheetRow = rowIdx + 2;
      await this.writeRange(`${TAB_FOLDERS}!A${sheetRow}:C${sheetRow}`, rowValues);
    } else {
      await this.appendRows(`${TAB_FOLDERS}!A:C`, rowValues);
    }
  }

  async deleteFolder(userId: string, folderId: string): Promise<void> {
    const rows = await this.readRange(`${TAB_FOLDERS}!A2:C`);
    const found = rows.find((r) => r[0] === folderId && r[2]);
    if (!found) return;
    const folder = await this.decodeDataCell<BwFolderRecord>(
      found[2]!,
      `hugo-bw:sheet:folder:v1:${found[0]!}`,
    );
    if (folder.userId === userId) {
      await this.deleteRowsByIds(TAB_FOLDERS, [folderId]);
    }
  }

  async listCiphers(userId: string): Promise<BwCipherRecord[]> {
    const rows = await this.readRange(`${TAB_CIPHERS}!A2:D`);
    const out: BwCipherRecord[] = [];
    for (const row of rows) {
      if (!row[0] || !row[3]) continue;
      const cipher = await this.decodeDataCell<BwCipherRecord>(
        row[3],
        `hugo-bw:sheet:cipher:v1:${row[0]}`,
      );
      if (cipher.userId === userId) {
        out.push(cipher);
      }
    }
    return out;
  }

  async upsertCiphers(ciphers: BwCipherRecord[]): Promise<void> {
    if (ciphers.length === 0) return;
    const existingRows = await this.readRange(`${TAB_CIPHERS}!A2:A`);
    const rowMap = new Map<string, number>();
    existingRows.forEach((r, idx) => {
      if (r[0]) rowMap.set(r[0], idx + 2);
    });

    const updates: Array<{ range: string; values: string[][] }> = [];
    const appends: string[][] = [];

    for (const cipher of ciphers) {
      const dataCell = await this.encodeDataCell(
        cipher,
        `hugo-bw:sheet:cipher:v1:${cipher.id}`,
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
    const owned = new Set((await this.listCiphers(userId)).map((c) => c.id));
    const authorizedIds = cipherIds.filter((id) => owned.has(id));
    if (authorizedIds.length > 0) {
      await this.deleteRowsByIds(TAB_CIPHERS, authorizedIds);
    }
  }

  private async deleteRowsByIds(tabName: string, ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    const targetSet = new Set(ids);
    const idRows = await this.readRange(`${tabName}!A2:A`);
    const zeroBasedIndices: number[] = [];
    idRows.forEach((row, idx) => {
      if (row[0] && targetSet.has(row[0])) {
        zeroBasedIndices.push(idx + 1);
      }
    });
    if (zeroBasedIndices.length === 0) return;

    const sheetIds = await this.getSheetIds();
    const sheetId = sheetIds.get(tabName);
    if (sheetId === undefined) return;

    zeroBasedIndices.sort((a, b) => b - a);
    await this.sheetsRequest(':batchUpdate', {
      method: 'POST',
      body: JSON.stringify({
        requests: zeroBasedIndices.map((rowIndex) => ({
          deleteDimension: {
            range: {
              sheetId,
              dimension: 'ROWS',
              startIndex: rowIndex,
              endIndex: rowIndex + 1,
            },
          },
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
