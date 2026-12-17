import {
  base64ToBytes,
  bytesToBase64Url,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
import type {
  AuditLogEntry,
  EncryptedVaultItem,
  VaultMeta,
} from '@hugo-pass/shared-types';
import type { KVStore, ServerAuthRecord, VaultStorageAdapter } from '../types.js';

const SHEETS_API_BASE = 'https://sheets.googleapis.com/v4/spreadsheets';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SHEETS_SCOPE = 'https://www.googleapis.com/auth/spreadsheets';

const TAB_META = 'VaultMeta';
const TAB_ITEMS = 'VaultItems';
const TAB_AUDIT = 'AuditLogs';

export interface GoogleSheetsConfig {
  serviceAccountEmail: string;
  privateKeyPem: string;
  spreadsheetId: string;
  kv: KVStore;
  fetchImpl?: typeof fetch;
}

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

export class GoogleSheetsStorageAdapter implements VaultStorageAdapter {
  private readonly email: string;
  private readonly privateKeyPem: string;
  private readonly spreadsheetId: string;
  private readonly kv: KVStore;
  private readonly fetchFn: typeof fetch;

  constructor(config: GoogleSheetsConfig) {
    this.email = config.serviceAccountEmail;
    this.privateKeyPem = config.privateKeyPem;
    this.spreadsheetId = config.spreadsheetId;
    this.kv = config.kv;
    const rawFetch = config.fetchImpl;
    this.fetchFn =
      !rawFetch || rawFetch === globalThis.fetch
        ? (input, init) => globalThis.fetch(input, init)
        : (input, init) => rawFetch(input, init);
  }

  private async getAccessToken(): Promise<string> {
    const cacheKey = `google:oauth_token:${this.spreadsheetId}`;
    const cached = await this.kv.get(cacheKey);
    if (cached) return cached;

    const nowSec = Math.floor(Date.now() / 1000);
    const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
    const payload = bytesToBase64Url(
      utf8ToBytes(
        JSON.stringify({
          iss: this.email,
          scope: SHEETS_SCOPE,
          aud: GOOGLE_TOKEN_URL,
          iat: nowSec,
          exp: nowSec + 3600,
        }),
      ),
    );
    const signingInput = `${header}.${payload}`;
    const derBytes = pemToDerBytes(this.privateKeyPem);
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

  private async sheetsRequest<T>(
    path: string,
    init: RequestInit = {},
  ): Promise<T> {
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
    // CRITICAL: Always use valueInputOption=RAW to prevent formula injection / parsing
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

  async ensureSchema(): Promise<void> {
    const meta = await this.sheetsRequest<{
      sheets?: Array<{ properties?: { title?: string } }>;
    }>('?fields=sheets.properties.title');

    const existing = new Set(
      (meta.sheets ?? [])
        .map((s) => s.properties?.title)
        .filter((t): t is string => Boolean(t)),
    );

    const requiredTabs = [TAB_META, TAB_ITEMS, TAB_AUDIT];
    const missing = requiredTabs.filter((tab) => !existing.has(tab));
    if (missing.length > 0) {
      await this.sheetsRequest(':batchUpdate', {
        method: 'POST',
        body: JSON.stringify({
          requests: missing.map((title) => ({
            addSheet: { properties: { title } },
          })),
        }),
      });
    }

    const metaRows = await this.readRange(`${TAB_META}!A1:C1`);
    if (metaRows.length === 0) {
      await this.writeRange(`${TAB_META}!A1:C1`, [['key', 'value', 'updated_at']]);
    }
    const itemRows = await this.readRange(`${TAB_ITEMS}!A1:E1`);
    if (itemRows.length === 0) {
      await this.writeRange(`${TAB_ITEMS}!A1:E1`, [
        ['item_id', 'version', 'updated_at', 'deleted', 'ciphertext'],
      ]);
    }
    const auditRows = await this.readRange(`${TAB_AUDIT}!A1:G1`);
    if (auditRows.length === 0) {
      await this.writeRange(`${TAB_AUDIT}!A1:G1`, [
        ['timestamp', 'event', 'device_id', 'device_name', 'ip_hash', 'status', 'detail'],
      ]);
    }
  }

  private async getMetaEntry<T>(keyName: string): Promise<T | null> {
    const rows = await this.readRange(`${TAB_META}!A2:C50`);
    const found = rows.find((r) => r[0] === keyName);
    if (!found || !found[1]) return null;
    return JSON.parse(found[1]) as T;
  }

  private async setMetaEntry(keyName: string, value: unknown): Promise<void> {
    const rows = await this.readRange(`${TAB_META}!A2:C50`);
    const rowIdx = rows.findIndex((r) => r[0] === keyName);
    const serialized = JSON.stringify(value);
    const updatedAt = String(Date.now());
    if (rowIdx >= 0) {
      const sheetRow = rowIdx + 2;
      await this.writeRange(`${TAB_META}!A${sheetRow}:C${sheetRow}`, [
        [keyName, serialized, updatedAt],
      ]);
    } else {
      await this.appendRows(`${TAB_META}!A:C`, [[keyName, serialized, updatedAt]]);
    }
  }

  async getVaultMeta(): Promise<VaultMeta | null> {
    return this.getMetaEntry<VaultMeta>('vault_meta');
  }

  async saveVaultMeta(meta: VaultMeta): Promise<void> {
    await this.setMetaEntry('vault_meta', meta);
  }

  async getAuthRecord(): Promise<ServerAuthRecord | null> {
    return this.getMetaEntry<ServerAuthRecord>('auth_record');
  }

  async saveAuthRecord(record: ServerAuthRecord): Promise<void> {
    await this.setMetaEntry('auth_record', record);
  }

  async listItems(): Promise<EncryptedVaultItem[]> {
    const rows = await this.readRange(`${TAB_ITEMS}!A2:E`);
    const items: EncryptedVaultItem[] = [];
    for (const row of rows) {
      const itemId = row[0];
      const versionStr = row[1];
      const updatedAtStr = row[2];
      const deletedStr = row[3];
      const ciphertext = row[4];
      if (!itemId || !versionStr || !updatedAtStr || !ciphertext) continue;
      items.push({
        itemId,
        version: Number(versionStr),
        updatedAt: Number(updatedAtStr),
        deleted: deletedStr === 'true',
        ciphertext,
      });
    }
    return items;
  }

  async upsertItems(items: EncryptedVaultItem[]): Promise<void> {
    if (items.length === 0) return;

    const existingRows = await this.readRange(`${TAB_ITEMS}!A2:A`);
    const rowMap = new Map<string, number>();
    existingRows.forEach((row, idx) => {
      if (row[0]) rowMap.set(row[0], idx + 2);
    });

    const updates: Array<{ range: string; values: string[][] }> = [];
    const appends: string[][] = [];

    for (const item of items) {
      const rowData = [
        item.itemId,
        String(item.version),
        String(item.updatedAt),
        item.deleted ? 'true' : 'false',
        item.ciphertext,
      ];
      const existingRow = rowMap.get(item.itemId);
      if (existingRow !== undefined) {
        updates.push({
          range: `${TAB_ITEMS}!A${existingRow}:E${existingRow}`,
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
      await this.appendRows(`${TAB_ITEMS}!A:E`, appends);
    }
  }

  async appendAuditLog(entry: AuditLogEntry): Promise<void> {
    await this.appendRows(`${TAB_AUDIT}!A:G`, [
      [
        entry.timestamp,
        entry.event,
        entry.deviceId,
        entry.deviceName,
        entry.ipHash,
        entry.status,
        entry.detail ?? '',
      ],
    ]);
  }

  async listAuditLogs(limit = 50): Promise<AuditLogEntry[]> {
    const rows = await this.readRange(`${TAB_AUDIT}!A2:G`);
    const entries: AuditLogEntry[] = [];
    for (const row of rows.slice(-limit).reverse()) {
      if (!row[0] || !row[1]) continue;
      entries.push({
        timestamp: row[0],
        event: row[1] as AuditLogEntry['event'],
        deviceId: row[2] ?? '',
        deviceName: row[3] ?? '',
        ipHash: row[4] ?? '',
        status: (row[5] as AuditLogEntry['status']) ?? 'SUCCESS',
        detail: row[6] || undefined,
      });
    }
    return entries;
  }
}
