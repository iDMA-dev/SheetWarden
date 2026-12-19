import { createBitwardenApp } from './app.js';
import { D1KVStore } from './storage/d1-kv.js';
import type { BitwardenWorkerEnv } from './types.js';

const app = createBitwardenApp();

export default {
  fetch: app.fetch,
  async scheduled(
    _controller: ScheduledController,
    env: BitwardenWorkerEnv,
    ctx: ExecutionContext,
  ): Promise<void> {
    if (env.BW_DB) {
      const store = new D1KVStore(env.BW_DB);
      ctx.waitUntil(store.pruneExpired());
    }
  },
};

export { createBitwardenApp, StorageNotConnectedError } from './app.js';
export type {
  CreateBitwardenAppOptions,
  StorageResolutionContext,
} from './app.js';
export { D1KVStore } from './storage/d1-kv.js';
export { MemoryKVStore, MemoryBitwardenStorage } from './storage/memory.js';
export { GoogleSheetsBitwardenAdapter } from './storage/google-sheets.js';
export { StorageIntegrityError } from './storage/errors.js';
export { migrateLegacySheetEncryption } from './storage/migration.js';
export type { BitwardenStorageAdapter } from './storage/interface.js';
export type {
  BitwardenWorkerEnv,
  BwAuditEntry,
  BwCipherRecord,
  BwDeviceRecord,
  BwFolderRecord,
  BwUserRecord,
  D1DatabaseLike,
  D1PreparedStatementLike,
  KVStore,
  PortalSessionRecord,
  UserStorageBinding,
} from './types.js';
