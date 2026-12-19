import { z } from 'zod';
import {
  base64ToBytes,
  bytesToBase64Url,
  toBufferSource,
  utf8ToBytes,
} from '@hugo-pass/crypto-core';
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
  sha256Hex,
  type ServerEncKeyInput,
  type WorkerEncryptionPurpose,
} from '../security/server-crypto.js';
import type { KVStore, ServerAuthRecord, VaultStorageAdapter } from '../types.js';

const SHEETS_API_BASE = 'https://sheets.googleapis.com/v4/spreadsheets';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SHEETS_SCOPE = 'https://www.googleapis.com/auth/spreadsheets';

const TAB_META = 'VaultMeta';
const TAB_ITEMS = 'VaultItems';
const TAB_AUDIT = 'AuditLogs';

export class WorkerStorageIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkerStorageIntegrityError';
  }
}

export const ServerAuthRecordSchema = z
  .object({
    serverSalt: z.string().min(8).max(256),
    serverAuthHash: z.string().min(16).max(512),
    encryptedTotpSecret: z.string().min(1).max(4096),
    recoveryCodeHashes: z.array(z.string().min(16).max(256)).max(50),
    authGeneration: z.number().int().min(1).max(1_000_000_000),
    updatedAt: z.number().int().min(0),
  })
  .strict();

export interface GoogleSheetsConfig {
  serviceAccountEmail: string;
  privateKeyPem: string;
  spreadsheetId: string;
  kv: KVStore;
  serverEncKey?: ServerEncKeyInput;
  allowPlaintextDev?: boolean;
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
  private readonly serverEncKey?: ServerEncKeyInput;
  private readonly fetchFn: typeof fetch;

  constructor(config: GoogleSheetsConfig) {
    if (!config.serverEncKey && !config.allowPlaintextDev) {
      throw new WorkerStorageIntegrityError(
        'GoogleSheetsStorageAdapter requires serverEncKey unless allowPlaintextDev=true',
      );
    }
    this.email = config.serviceAccountEmail;
    this.privateKeyPem = config.privateKeyPem;
    this.spreadsheetId = config.spreadsheetId;
    this.kv = config.kv;
    this.serverEncKey = config.serverEncKey;
    const rawFetch = config.fetchImpl;
    this.fetchFn =
      !rawFetch || rawFetch === globalThis.fetch
        ? (input, init) => globalThis.fetch(input, init)
        : (input, init) => rawFetch(input, init);
  }

  private async getAccessToken(): Promise<string> {
    const contextHash = await sha256Hex(`${this.email.trim().toLowerCase()}|${this.spreadsheetId}`);
    const cacheKey = `google:oauth_token:v2:${contextHash}`;
    const aad = `hugo-pass:google-at:v2:${contextHash}`;
    const cached = await this.kv.get(cacheKey);
    if (cached) {
      if (this.serverEncKey) {
        if (isEncryptedEnvelope(cached)) {
          try {
            return await decryptServerSecret(this.serverEncKey, cached, aad, 'google-at');
          } catch {
            await this.kv.delete(cacheKey);
          }
        } else {
          await this.kv.delete(cacheKey);
        }
      } else if (!isEncryptedEnvelope(cached)) {
        return cached;
      }
    }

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
    const toCache = this.serverEncKey
      ? await encryptServerSecret(this.serverEncKey, data.access_token, aad, 'google-at')
      : data.access_token;
    await this.kv.put(cacheKey, toCache, { expirationTtl: ttl });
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

  private metaAad(keyName: string): string {
    return `hugo-pass:${keyName}:v1:${this.spreadsheetId}`;
  }

  private async getMetaEntry<T>(
    keyName: string,
    purpose: WorkerEncryptionPurpose,
    schema: z.ZodType<T>,
  ): Promise<T | null> {
    const rows = await this.readRange(`${TAB_META}!A2:C50`);
    const matches = rows.filter((r) => r[0] === keyName);
    if (matches.length > 1) {
      throw new WorkerStorageIntegrityError(`Duplicate '${keyName}' row in VaultMeta`);
    }
    const found = matches[0];
    if (!found || !found[1]) return null;

    let rawJson: string;
    if (this.serverEncKey) {
      if (!isEncryptedEnvelope(found[1])) {
        throw new WorkerStorageIntegrityError(
          `Plaintext '${keyName}' rejected while at-rest encryption is enabled`,
        );
      }
      try {
        rawJson = await decryptServerSecret(
          this.serverEncKey,
          found[1],
          this.metaAad(keyName),
          purpose,
        );
      } catch {
        throw new WorkerStorageIntegrityError(
          `Failed to decrypt or verify '${keyName}' in VaultMeta`,
        );
      }
    } else {
      if (isEncryptedEnvelope(found[1])) {
        throw new WorkerStorageIntegrityError(
          `Encrypted '${keyName}' cannot be read without serverEncKey`,
        );
      }
      rawJson = found[1];
    }

    const parsed = safeJsonParse(rawJson);
    const validated = schema.safeParse(parsed);
    if (!validated.success) {
      throw new WorkerStorageIntegrityError(
        `Invalid '${keyName}' schema in VaultMeta`,
      );
    }
    return validated.data;
  }

  private async setMetaEntry<T>(
    keyName: string,
    value: T,
    purpose: WorkerEncryptionPurpose,
    schema: z.ZodType<T>,
  ): Promise<void> {
    const validated = schema.parse(value);
    const rows = await this.readRange(`${TAB_META}!A2:C50`);
    const rowIdx = rows.findIndex((r) => r[0] === keyName);
    const json = JSON.stringify(validated);
    const serialized = this.serverEncKey
      ? await encryptServerSecret(this.serverEncKey, json, this.metaAad(keyName), purpose)
      : json;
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
    return this.getMetaEntry('vault_meta', 'meta', VaultMetaSchema);
  }

  async saveVaultMeta(meta: VaultMeta): Promise<void> {
    await this.setMetaEntry('vault_meta', meta, 'meta', VaultMetaSchema);
  }

  async getAuthRecord(): Promise<ServerAuthRecord | null> {
    return this.getMetaEntry('auth_record', 'auth', ServerAuthRecordSchema);
  }

  async saveAuthRecord(record: ServerAuthRecord): Promise<void> {
    await this.setMetaEntry('auth_record', record, 'auth', ServerAuthRecordSchema);
  }

  async listItems(): Promise<EncryptedVaultItem[]> {
    const rows = await this.readRange(`${TAB_ITEMS}!A2:E`);
    const seenIds = new Set<string>();
    const items: EncryptedVaultItem[] = [];
    for (const row of rows) {
      const itemId = row[0];
      const versionStr = row[1];
      const updatedAtStr = row[2];
      const deletedStr = row[3];
      const ciphertext = row[4];
      if (!itemId && !ciphertext) continue;
      if (!itemId || !versionStr || !updatedAtStr || !ciphertext) {
        throw new WorkerStorageIntegrityError('Malformed row in VaultItems');
      }
      if (seenIds.has(itemId)) {
        throw new WorkerStorageIntegrityError(`Duplicate itemId '${itemId}' in VaultItems`);
      }
      seenIds.add(itemId);

      const candidate = EncryptedVaultItemSchema.safeParse({
        itemId,
        version: Number(versionStr),
        updatedAt: Number(updatedAtStr),
        deleted: deletedStr === 'true',
        ciphertext,
      });
      if (!candidate.success) {
        throw new WorkerStorageIntegrityError(`Invalid item row '${itemId}' in VaultItems`);
      }
      items.push(candidate.data);
    }
    return items;
  }

  async upsertItems(items: EncryptedVaultItem[]): Promise<void> {
    if (items.length === 0) return;

    const existingRows = await this.readRange(`${TAB_ITEMS}!A2:A`);
    const rowMap = new Map<string, number>();
    existingRows.forEach((row, idx) => {
      if (!row[0]) return;
      if (rowMap.has(row[0])) {
        throw new WorkerStorageIntegrityError(`Duplicate itemId '${row[0]}' in VaultItems`);
      }
      rowMap.set(row[0], idx + 2);
    });

    const updates: Array<{ range: string; values: string[][] }> = [];
    const appends: string[][] = [];

    for (const item of items) {
      const validated = EncryptedVaultItemSchema.parse(item);
      const rowData = [
        validated.itemId,
        String(validated.version),
        String(validated.updatedAt),
        validated.deleted ? 'true' : 'false',
        validated.ciphertext,
      ];
      const existingRow = rowMap.get(validated.itemId);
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
