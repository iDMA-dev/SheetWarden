import { generateRandomToken } from './crypto.js';
import type { KVStore } from '../types.js';

export class VaultWriteLockTimeoutError extends Error {
  constructor() {
    super('Concurrent vault write in progress; please retry.');
    this.name = 'VaultWriteLockTimeoutError';
  }
}

export class VaultWriteLockLostError extends Error {
  constructor() {
    super('Vault write lock lease was lost before commit; please retry.');
    this.name = 'VaultWriteLockLostError';
  }
}

export class VaultStorageReboundError extends Error {
  constructor() {
    super('Active Google Sheet binding changed while waiting to write; please refresh.');
    this.name = 'VaultStorageReboundError';
  }
}

export interface WriteLockLease {
  readonly keys: readonly string[];
  assertHeld(): Promise<void>;
}

export interface VaultWriteLockOptions {
  ttlSeconds?: number;
  maxAttempts?: number;
  delayMs?: number;
  heartbeatMs?: number;
  disableHeartbeat?: boolean;
}

export type VaultWriteLockTarget =
  | string
  | {
      email?: string;
      userId?: string;
      spreadsheetIds?: Array<string | null | undefined>;
      storage?: { getSpreadsheetId?: () => string };
      extraKeys?: string[];
    };

export function bindingLockKey(email: string): string {
  return `bw:lock:binding:${email.trim().toLowerCase()}`;
}

export function vaultLockKey(userId: string): string {
  return `bw:lock:vault:${userId}`;
}

export function sheetLockKey(spreadsheetId: string): string {
  return `bw:lock:sheet:${spreadsheetId}`;
}

/**
 * Acquires one or more D1 lock keys in sorted lexicographical order using atomic
 * `putIfAbsent` leases, extends them via periodic heartbeat, verifies lease ownership
 * via `lease.assertHeld()`, and releases all held keys via `compareAndSwap` in `finally`.
 */
export async function withOrderedWriteLocks<T>(
  kv: KVStore,
  rawKeys: string[],
  fn: (lease: WriteLockLease) => Promise<T>,
  options?: VaultWriteLockOptions,
): Promise<T> {
  const keys = Array.from(new Set(rawKeys.filter((k) => k.length > 0))).sort();
  if (keys.length === 0) {
    return fn({
      keys: [],
      assertHeld: async () => {},
    });
  }

  const ttlSeconds = options?.ttlSeconds ?? 20;
  const maxAttempts = options?.maxAttempts ?? 25;
  const baseDelayMs = options?.delayMs ?? 40;
  const useBackoff = options?.delayMs === undefined;
  const token = generateRandomToken(16);

  let acquired = false;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const heldSoFar: string[] = [];
    let attemptOk = true;
    for (const key of keys) {
      if (await kv.putIfAbsent(key, token, { expirationTtl: ttlSeconds })) {
        heldSoFar.push(key);
      } else {
        attemptOk = false;
        break;
      }
    }
    if (attemptOk) {
      acquired = true;
      break;
    }
    for (let i = heldSoFar.length - 1; i >= 0; i--) {
      await kv.compareAndSwap(heldSoFar[i]!, token, null);
    }
    const rawDelay = useBackoff
      ? Math.min(400, baseDelayMs * Math.pow(1.45, attempt))
      : baseDelayMs;
    const jitter = useBackoff ? 0.75 + Math.random() * 0.5 : 1;
    await new Promise((resolve) => setTimeout(resolve, Math.round(rawDelay * jitter)));
  }

  if (!acquired) {
    throw new VaultWriteLockTimeoutError();
  }

  let leaseLost = false;
  let released = false;
  let timer: ReturnType<typeof setInterval> | undefined;
  let inFlightRenew: Promise<void> | null = null;

  const renewAll = async (): Promise<boolean> => {
    if (leaseLost || released) return false;
    for (const key of keys) {
      const ok = await kv.compareAndSwap(key, token, token, {
        expirationTtl: ttlSeconds,
      });
      if (!ok) {
        leaseLost = true;
        if (timer !== undefined) {
          clearInterval(timer);
          timer = undefined;
        }
        return false;
      }
    }
    return true;
  };

  if (!options?.disableHeartbeat) {
    const heartbeatMs =
      options?.heartbeatMs ??
      Math.max(250, Math.min(5000, Math.floor((ttlSeconds * 1000) / 3)));
    timer = setInterval(() => {
      if (inFlightRenew || leaseLost || released) return;
      inFlightRenew = renewAll()
        .then(() => {})
        .catch(() => {
          leaseLost = true;
        })
        .finally(() => {
          inFlightRenew = null;
        });
    }, heartbeatMs);
  }

  const lease: WriteLockLease = {
    keys,
    async assertHeld(): Promise<void> {
      if (leaseLost || released) {
        throw new VaultWriteLockLostError();
      }
      if (inFlightRenew) {
        await inFlightRenew;
      }
      if (leaseLost || released || !(await renewAll())) {
        leaseLost = true;
        throw new VaultWriteLockLostError();
      }
    },
  };

  try {
    return await fn(lease);
  } finally {
    released = true;
    if (timer !== undefined) {
      clearInterval(timer);
      timer = undefined;
    }
    if (inFlightRenew) {
      try {
        await inFlightRenew;
      } catch {
        // ignore renewal errors during teardown
      }
    }
    for (let i = keys.length - 1; i >= 0; i--) {
      await kv.compareAndSwap(keys[i]!, token, null);
    }
  }
}

/**
 * Serializes mutating operations across both the Bitwarden user vault (`bw:lock:vault:<userId>`)
 * and any underlying Google Spreadsheet (`bw:lock:sheet:<spreadsheetId>`).
 */
export async function withVaultWriteLock<T>(
  kv: KVStore,
  target: VaultWriteLockTarget,
  fn: (lease: WriteLockLease) => Promise<T>,
  options?: VaultWriteLockOptions,
): Promise<T> {
  const keys: string[] = [];
  if (typeof target === 'string') {
    if (target) keys.push(vaultLockKey(target));
  } else {
    if (target.email) {
      keys.push(bindingLockKey(target.email));
    }
    if (target.userId) {
      keys.push(vaultLockKey(target.userId));
    }
    if (target.spreadsheetIds) {
      for (const sid of target.spreadsheetIds) {
        if (sid) keys.push(sheetLockKey(sid));
      }
    }
    const storageSid = target.storage?.getSpreadsheetId?.();
    if (storageSid) {
      keys.push(sheetLockKey(storageSid));
    }
    if (target.extraKeys) {
      keys.push(...target.extraKeys);
    }
  }
  return withOrderedWriteLocks(kv, keys, fn, options);
}

/**
 * Waits for an active Sheet write lock to finish releasing during maintenance quiesce.
 */
export async function waitForSheetWriteDrain(
  kv: KVStore,
  spreadsheetId: string,
  options?: { maxAttempts?: number; delayMs?: number },
): Promise<boolean> {
  const key = sheetLockKey(spreadsheetId);
  const maxAttempts = options?.maxAttempts ?? 120;
  const delayMs = options?.delayMs ?? 100;
  for (let i = 0; i < maxAttempts; i++) {
    if ((await kv.get(key)) === null) {
      return true;
    }
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
  return (await kv.get(key)) === null;
}

export const withUserSecurityLock = withVaultWriteLock;
