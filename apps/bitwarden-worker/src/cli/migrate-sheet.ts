import { readFile, writeFile } from 'node:fs/promises';
import { parseServerKeyring } from '../security/crypto.js';
import { MemoryKVStore } from '../storage/memory.js';
import {
  migrateLegacySheetEncryption,
  restoreSheetFromMigrationBackup,
  type SheetMigrationBackup,
} from '../storage/migration.js';

function printUsage(): void {
  console.log(`Usage: node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs [options]

Explicitly migrates legacy plaintext or older v1/v2 encrypted Google Sheets
to the active v2.gcm.<SERVER_ENC_KEY_ID> key version with a pre-write backup,
or restores a backup via --restore <backup-file.json>.

Options:
  --help, -h                    Show this help message
  --restore <backup-file.json>  Restore a sheet-backup-*.json snapshot (requires CONFIRM_RESTORE=YES)

Required environment variables:
  GOOGLE_SPREADSHEET_ID         Target Google Spreadsheet ID
  GOOGLE_SERVICE_ACCOUNT_EMAIL  Google Service Account email (or run via API helper for BYO OAuth)
  GOOGLE_PRIVATE_KEY            Google Service Account PEM private key
  SERVER_ENC_KEY                Active 32-byte base64 master encryption key
  CONFIRM_MIGRATION=YES         Explicit confirmation gate for migration (or CONFIRM_RESTORE=YES for --restore)

Optional environment variables:
  SERVER_ENC_KEY_ID             Active key ID (default: k1)
  SERVER_ENC_KEY_PREVIOUS       Comma-separated <kid>:<base64Key> list for decrypting old rows
  ROTATE_TO_ACTIVE_KEY=true     Re-encrypt v1.gcm.* and older v2.gcm.<oldKid>.* rows (incl. 2FA TOTP) to active key ID
  REENCRYPT_V1_TO_V2=true       Alias for ROTATE_TO_ACTIVE_KEY=true

Live Vault Safety:
  1. Enable MAINTENANCE_READ_ONLY=true on the Worker so new writes return 503.
  2. Drain in-flight Worker writes by confirming no active bw:lock:sheet:<id> lease remains in D1 before running.
  3. Direct manual edits in the Google Sheets web UI are prohibited during maintenance (Sheets read+write checks are separate requests).
`);
}

function getRestoreFilePath(): string | undefined {
  const idx = process.argv.indexOf('--restore');
  if (idx !== -1) {
    return process.argv[idx + 1];
  }
  const eqArg = process.argv.find((a) => a.startsWith('--restore='));
  if (eqArg) {
    return eqArg.slice('--restore='.length);
  }
  return process.env.RESTORE_BACKUP_FILE;
}

async function main(): Promise<void> {
  if (process.argv.includes('--help') || process.argv.includes('-h')) {
    printUsage();
    return;
  }

  const spreadsheetId = process.env.GOOGLE_SPREADSHEET_ID;
  const serviceAccountEmail = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL;
  const privateKeyPem = process.env.GOOGLE_PRIVATE_KEY;
  const serverEncKey = process.env.SERVER_ENC_KEY;
  const restorePath = getRestoreFilePath();

  if (!spreadsheetId || !serviceAccountEmail || !privateKeyPem || !serverEncKey) {
    console.error(
      'Missing required env vars: GOOGLE_SPREADSHEET_ID, GOOGLE_SERVICE_ACCOUNT_EMAIL, GOOGLE_PRIVATE_KEY, SERVER_ENC_KEY',
    );
    process.exit(1);
  }

  const keyring = parseServerKeyring(
    serverEncKey,
    process.env.SERVER_ENC_KEY_ID,
    process.env.SERVER_ENC_KEY_PREVIOUS,
  );

  if (restorePath) {
    if (process.env.CONFIRM_RESTORE !== 'YES') {
      console.error('Refusing to restore without CONFIRM_RESTORE=YES.');
      process.exit(1);
    }
    const rawBackup = await readFile(restorePath, 'utf8');
    const backup = JSON.parse(rawBackup) as SheetMigrationBackup;
    if (backup.spreadsheetId && backup.spreadsheetId !== spreadsheetId) {
      console.error(
        `Backup spreadsheetId (${backup.spreadsheetId}) does not match GOOGLE_SPREADSHEET_ID (${spreadsheetId}).`,
      );
      process.exit(1);
    }
    const restored = await restoreSheetFromMigrationBackup({
      adapterConfig: {
        authMode: 'service-account',
        serviceAccountEmail,
        privateKeyPem,
        spreadsheetId,
        kv: new MemoryKVStore(),
        serverEncKey: keyring,
      },
      backup,
      confirmRestore: true,
    });
    console.log('Restore complete:', restored);
    return;
  }

  const confirm = process.env.CONFIRM_MIGRATION === 'YES';
  const rotateToActiveKey =
    process.env.ROTATE_TO_ACTIVE_KEY === 'true' ||
    process.env.REENCRYPT_V1_TO_V2 === 'true';

  if (!confirm) {
    console.error(
      'Refusing to run without CONFIRM_MIGRATION=YES. A pre-write JSON backup will be written to ./sheet-backup-<timestamp>.json.',
    );
    process.exit(1);
  }

  const result = await migrateLegacySheetEncryption({
    adapterConfig: {
      authMode: 'service-account',
      serviceAccountEmail,
      privateKeyPem,
      spreadsheetId,
      kv: new MemoryKVStore(),
      serverEncKey: keyring,
    },
    targetKeyring: keyring,
    confirmMigration: true,
    rotateToActiveKey,
    onBackup: async (backup) => {
      const filename = `sheet-backup-${Date.now()}.json`;
      await writeFile(filename, JSON.stringify(backup, null, 2), { mode: 0o600 });
      console.log(`Saved pre-migration backup to ${filename}`);
    },
  });

  console.log('Migration complete:', result);
}

main().catch((err) => {
  console.error('Migration failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
