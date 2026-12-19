import {
  decryptAtRest,
  encryptAtRest,
  isEncryptedEnvelope,
  parseServerKeyring,
  type ServerEncKeyInput,
} from '../security/crypto.js';
import {
  withVaultWriteLock,
  type VaultWriteLockOptions,
} from '../security/locks.js';
import type { KVStore, UserStorageBinding } from '../types.js';
import { StorageIntegrityError } from './errors.js';
import {
  GoogleSheetsBitwardenAdapter,
  TAB_CIPHERS,
  TAB_FOLDERS,
  TAB_USERS,
  TOMBSTONE_ROW_ID,
  type GoogleSheetsBitwardenConfig,
} from './google-sheets.js';
import {
  BwCipherRecordSchema,
  BwFolderRecordSchema,
  BwUserRecordSchema,
  parseValidatedRecord,
} from './schemas.js';

export interface SheetMigrationBackup {
  exportedAt: string;
  spreadsheetId: string;
  usersRows: string[][];
  foldersRows: string[][];
  ciphersRows: string[][];
}

export interface SheetMigrationResult {
  usersMigrated: number;
  foldersMigrated: number;
  ciphersMigrated: number;
  totpRotated: number;
  alreadyEncrypted: number;
  chunksWritten: number;
}

interface QueuedCellUpdate {
  tabName: string;
  sheetRow: number;
  rowId: string;
  originalCell: string;
  cellColIndex: number;
  range: string;
  value: string;
}

const TAB_READ_RANGES: Record<string, string> = {
  [TAB_USERS]: `${TAB_USERS}!A2:C`,
  [TAB_FOLDERS]: `${TAB_FOLDERS}!A2:C`,
  [TAB_CIPHERS]: `${TAB_CIPHERS}!A2:D`,
};

/**
 * Explicit one-shot migration & key-rotation tool for converting legacy plaintext,
 * `v1.gcm`, or older `v2.gcm.<oldKid>` Sheet rows (including nested 2FA TOTP secrets)
 * to active `v2.gcm.<activeId>` encryption at rest.
 *
 * - Never runs in normal request handlers (enable `MAINTENANCE_READ_ONLY=true` during live rotation).
 * - Waits for and holds the Sheet-scoped D1 write lock (`bw:lock:sheet:<spreadsheetId>`) so in-flight
 *   Worker writes drain before the snapshot is taken, and fences every chunk write against lease loss.
 * - Requires explicit `confirmMigration: true`.
 * - Exports a full backup snapshot via `onBackup` BEFORE modifying any cell.
 * - Writes in idempotent chunks and re-verifies each chunk's row IDs & prior cells before writing,
 *   failing closed (`CONCURRENT_MODIFICATION`) if out-of-band edits changed the Sheet.
 */
export async function migrateLegacySheetEncryption(params: {
  adapterConfig: GoogleSheetsBitwardenConfig;
  targetKeyring: ServerEncKeyInput;
  confirmMigration: boolean;
  onBackup: (backup: SheetMigrationBackup) => Promise<void>;
  reencryptV1ToV2?: boolean;
  rotateToActiveKey?: boolean;
  chunkSize?: number;
  verifyBeforeWrite?: boolean;
  lockKv?: KVStore;
  acquireSheetLock?: boolean;
  lockOptions?: VaultWriteLockOptions;
}): Promise<SheetMigrationResult> {
  if (!params.confirmMigration) {
    throw new StorageIntegrityError(
      'Migration refused: confirmMigration=true is required',
      'CONFIG_ERROR',
    );
  }

  const keyring =
    typeof params.targetKeyring === 'string'
      ? parseServerKeyring(params.targetKeyring)
      : params.targetKeyring;
  const activePrefix = `v2.gcm.${keyring.activeId}.`;
  const shouldRotate = Boolean(params.rotateToActiveKey || params.reencryptV1ToV2);
  const chunkSize = Math.max(1, Math.floor(params.chunkSize ?? 50));
  const verifyBeforeWrite = params.verifyBeforeWrite !== false;

  const baseAdapter = new GoogleSheetsBitwardenAdapter({
    ...params.adapterConfig,
    serverEncKey: keyring,
  });

  const runMigration = async (
    adapter: GoogleSheetsBitwardenAdapter,
  ): Promise<SheetMigrationResult> => {
    const [usersRows, foldersRows, ciphersRows] = await Promise.all([
      adapter.readRawRowsForMigration(`${TAB_USERS}!A2:C`),
      adapter.readRawRowsForMigration(`${TAB_FOLDERS}!A2:C`),
      adapter.readRawRowsForMigration(`${TAB_CIPHERS}!A2:D`),
    ]);

    await params.onBackup({
      exportedAt: new Date().toISOString(),
      spreadsheetId: params.adapterConfig.spreadsheetId,
      usersRows,
      foldersRows,
      ciphersRows,
    });

    const updates: QueuedCellUpdate[] = [];
    let usersMigrated = 0;
    let foldersMigrated = 0;
    let ciphersMigrated = 0;
    let totpRotated = 0;
    let alreadyEncrypted = 0;

    async function processTab<T>(
      rows: string[][],
      tabName: string,
      cellColIndex: number,
      cellColLetter: string,
      aadPrefix: string,
      schema: import('zod').ZodType<T>,
      onMigrated: () => void,
    ): Promise<void> {
      const seenIds = new Set<string>();
      for (let i = 0; i < rows.length; i++) {
        const row = rows[i]!;
        const rowId = row[0];
        const cell = row[cellColIndex];
        if (rowId === TOMBSTONE_ROW_ID) continue;
        if (!rowId && !cell) continue;
        if (!rowId || !cell) {
          throw new StorageIntegrityError(
            `Incomplete row ${i + 2} in ${tabName}`,
            'SCHEMA_INVALID',
          );
        }
        if (seenIds.has(rowId)) {
          throw new StorageIntegrityError(
            `Duplicate ID '${rowId}' in ${tabName}`,
            'DUPLICATE_ID',
          );
        }
        seenIds.add(rowId);

        const aad = `${aadPrefix}${rowId}`;
        let rawJson: string;
        let needsRowRewrite = false;
        if (isEncryptedEnvelope(cell)) {
          rawJson = await decryptAtRest(keyring, cell, aad, 'sheet');
          if (shouldRotate && !cell.startsWith(activePrefix)) {
            needsRowRewrite = true;
          }
        } else {
          rawJson = cell;
          needsRowRewrite = true;
        }

        const validated = parseValidatedRecord(rawJson, schema, rowId) as Record<
          string,
          unknown
        >;
        if (tabName === TAB_USERS) {
          const totpAadStr = `hugo-bw:totp:v1:${rowId}`;
          for (const field of ['encryptedTotpSecret', 'pendingEncryptedTotpSecret'] as const) {
            const val = validated[field];
            if (typeof val === 'string' && val.length > 0) {
              if (!isEncryptedEnvelope(val) || (shouldRotate && !val.startsWith(activePrefix))) {
                const plainTotp = isEncryptedEnvelope(val)
                  ? await decryptAtRest(keyring, val, totpAadStr, 'totp')
                  : val;
                validated[field] = await encryptAtRest(keyring, plainTotp, totpAadStr, 'totp');
                totpRotated += 1;
                needsRowRewrite = true;
              }
            }
          }
        }

        if (!needsRowRewrite) {
          alreadyEncrypted += 1;
          continue;
        }

        const encrypted = await encryptAtRest(
          keyring,
          JSON.stringify(validated),
          aad,
          'sheet',
        );
        const sheetRow = i + 2;
        updates.push({
          tabName,
          sheetRow,
          rowId,
          originalCell: cell,
          cellColIndex,
          range: `${tabName}!${cellColLetter}${sheetRow}`,
          value: encrypted,
        });
        onMigrated();
      }
    }

    await processTab(
      usersRows,
      TAB_USERS,
      2,
      'C',
      'hugo-bw:sheet:user:v1:',
      BwUserRecordSchema,
      () => {
        usersMigrated += 1;
      },
    );
    await processTab(
      foldersRows,
      TAB_FOLDERS,
      2,
      'C',
      'hugo-bw:sheet:folder:v1:',
      BwFolderRecordSchema,
      () => {
        foldersMigrated += 1;
      },
    );
    await processTab(
      ciphersRows,
      TAB_CIPHERS,
      3,
      'D',
      'hugo-bw:sheet:cipher:v1:',
      BwCipherRecordSchema,
      () => {
        ciphersMigrated += 1;
      },
    );

    let chunksWritten = 0;
    for (let i = 0; i < updates.length; i += chunkSize) {
      const chunk = updates.slice(i, i + chunkSize);
      if (verifyBeforeWrite) {
        const affectedTabs = Array.from(new Set(chunk.map((u) => u.tabName)));
        const latestByTab = new Map<string, string[][]>();
        await Promise.all(
          affectedTabs.map(async (tabName) => {
            const readRange = TAB_READ_RANGES[tabName]!;
            latestByTab.set(
              tabName,
              await adapter.readRawRowsForMigration(readRange),
            );
          }),
        );

        for (const u of chunk) {
          const latestRows = latestByTab.get(u.tabName) ?? [];
          const latestRow = latestRows[u.sheetRow - 2];
          if (
            !latestRow ||
            latestRow[0] !== u.rowId ||
            latestRow[u.cellColIndex] !== u.originalCell
          ) {
            throw new StorageIntegrityError(
              `Concurrent modification detected in ${u.tabName} row ${u.sheetRow} (id ${u.rowId}); aborting migration without overwriting.`,
              'CONCURRENT_MODIFICATION',
            );
          }
        }
      }

      await adapter.batchUpdateValuesForMigration(
        chunk.map((u) => ({
          range: u.range,
          values: [[u.value]],
        })),
      );
      chunksWritten += 1;
    }

    await adapter.appendAuditLog({
      timestamp: new Date().toISOString(),
      event: 'LEGACY_SHEET_MIGRATED',
      deviceId: 'migration-cli',
      ipHash: 'offline',
      status: 'SUCCESS',
      detail: `users:${usersMigrated},folders:${foldersMigrated},ciphers:${ciphersMigrated},totp:${totpRotated},chunks:${chunksWritten},rotate:${shouldRotate}`,
    });

    return {
      usersMigrated,
      foldersMigrated,
      ciphersMigrated,
      totpRotated,
      alreadyEncrypted,
      chunksWritten,
    };
  };

  if (params.acquireSheetLock === false) {
    return runMigration(baseAdapter);
  }

  return withVaultWriteLock(
    params.lockKv ?? params.adapterConfig.kv,
    { spreadsheetIds: [params.adapterConfig.spreadsheetId] },
    async (lease) => runMigration(baseAdapter.withWriteGuard(() => lease.assertHeld())),
    params.lockOptions,
  );
}

/**
 * Restores Sheet rows from a pre-migration JSON backup (`sheet-backup-<ts>.json`).
 * Requires explicit `confirmRestore: true`.
 */
export async function restoreSheetFromMigrationBackup(params: {
  adapterConfig: GoogleSheetsBitwardenConfig;
  backup: SheetMigrationBackup;
  confirmRestore: boolean;
  chunkSize?: number;
  lockKv?: KVStore;
  acquireSheetLock?: boolean;
  lockOptions?: VaultWriteLockOptions;
}): Promise<{ rowsRestored: number }> {
  if (!params.confirmRestore) {
    throw new StorageIntegrityError(
      'Backup restore refused: confirmRestore=true is required',
      'CONFIG_ERROR',
    );
  }
  const chunkSize = Math.max(1, Math.floor(params.chunkSize ?? 50));
  const baseAdapter = new GoogleSheetsBitwardenAdapter(params.adapterConfig);

  const runRestore = async (
    adapter: GoogleSheetsBitwardenAdapter,
  ): Promise<{ rowsRestored: number }> => {
    const updates: Array<{ range: string; values: string[][] }> = [];

    params.backup.usersRows.forEach((row, idx) => {
      const sheetRow = idx + 2;
      updates.push({
        range: `${TAB_USERS}!A${sheetRow}:C${sheetRow}`,
        values: [[row[0] ?? '', row[1] ?? '', row[2] ?? '']],
      });
    });
    params.backup.foldersRows.forEach((row, idx) => {
      const sheetRow = idx + 2;
      updates.push({
        range: `${TAB_FOLDERS}!A${sheetRow}:C${sheetRow}`,
        values: [[row[0] ?? '', row[1] ?? '', row[2] ?? '']],
      });
    });
    params.backup.ciphersRows.forEach((row, idx) => {
      const sheetRow = idx + 2;
      updates.push({
        range: `${TAB_CIPHERS}!A${sheetRow}:D${sheetRow}`,
        values: [[row[0] ?? '', row[1] ?? '', row[2] ?? '', row[3] ?? '']],
      });
    });

    for (let i = 0; i < updates.length; i += chunkSize) {
      await adapter.batchUpdateValuesForMigration(updates.slice(i, i + chunkSize));
    }

    await adapter.appendAuditLog({
      timestamp: new Date().toISOString(),
      event: 'MIGRATION_BACKUP_RESTORED',
      deviceId: 'migration-cli',
      ipHash: 'offline',
      status: 'SUCCESS',
      detail: `rows:${updates.length}`,
    });

    return { rowsRestored: updates.length };
  };

  if (params.acquireSheetLock === false) {
    return runRestore(baseAdapter);
  }

  return withVaultWriteLock(
    params.lockKv ?? params.adapterConfig.kv,
    { spreadsheetIds: [params.adapterConfig.spreadsheetId] },
    async (lease) => runRestore(baseAdapter.withWriteGuard(() => lease.assertHeld())),
    params.lockOptions,
  );
}

/**
 * Re-encrypts D1-stored OAuth secrets (`bw:binding:email:*`) to the active keyring ID
 * and clears cached Google access tokens encrypted under older key versions.
 */
export async function rotateKvEncryptedSecrets(
  kv: KVStore,
  targetKeyring: ServerEncKeyInput,
): Promise<{ bindingsRotated: number; cachesCleared: number }> {
  if (!kv.list) {
    return { bindingsRotated: 0, cachesCleared: 0 };
  }
  const keyring =
    typeof targetKeyring === 'string'
      ? parseServerKeyring(targetKeyring)
      : targetKeyring;
  const activePrefix = `v2.gcm.${keyring.activeId}.`;

  let bindingsRotated = 0;
  const bindings = await kv.list({ prefix: 'bw:binding:email:' });
  for (const entry of bindings.keys) {
    const raw = await kv.get(entry.name);
    if (!raw) continue;
    let binding: UserStorageBinding;
    try {
      binding = JSON.parse(raw) as UserStorageBinding;
    } catch {
      continue;
    }
    const email = binding.email.trim().toLowerCase();
    let changed = false;
    let encryptedRefreshToken = binding.encryptedRefreshToken;
    let encryptedOAuthClientSecret = binding.encryptedOAuthClientSecret;

    if (encryptedRefreshToken && !encryptedRefreshToken.startsWith(activePrefix)) {
      const plainRt = await decryptAtRest(
        keyring,
        encryptedRefreshToken,
        `hugo-bw:oauth-rt:v1:${email}`,
        'oauth-rt',
      );
      encryptedRefreshToken = await encryptAtRest(
        keyring,
        plainRt,
        `hugo-bw:oauth-rt:v1:${email}`,
        'oauth-rt',
      );
      changed = true;
    }
    if (
      encryptedOAuthClientSecret &&
      !encryptedOAuthClientSecret.startsWith(activePrefix)
    ) {
      const plainCs = await decryptAtRest(
        keyring,
        encryptedOAuthClientSecret,
        `hugo-bw:oauth-cs:v1:${email}`,
        'oauth-cs',
      );
      encryptedOAuthClientSecret = await encryptAtRest(
        keyring,
        plainCs,
        `hugo-bw:oauth-cs:v1:${email}`,
        'oauth-cs',
      );
      changed = true;
    }

    if (changed) {
      await kv.put(
        entry.name,
        JSON.stringify({
          ...binding,
          encryptedRefreshToken,
          encryptedOAuthClientSecret,
          updatedAt: new Date().toISOString(),
        } satisfies UserStorageBinding),
      );
      bindingsRotated += 1;
    }
  }

  let cachesCleared = 0;
  const tokenCaches = await kv.list({ prefix: 'bw:google:' });
  for (const entry of tokenCaches.keys) {
    await kv.delete(entry.name);
    cachesCleared += 1;
  }

  return { bindingsRotated, cachesCleared };
}
