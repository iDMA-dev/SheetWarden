import { createApp } from './app.js';

const app = createApp();

export default app;
export { createApp, isOriginAllowed } from './app.js';
export { MemoryKVStore, MemoryStorageAdapter } from './storage/memory.js';
export { GoogleSheetsStorageAdapter } from './storage/google-sheets.js';
export type {
  DeviceSessionRecord,
  KVStore,
  ServerAuthRecord,
  VaultStorageAdapter,
  WorkerEnv,
} from './types.js';
