import { sha256Hex } from '../security/crypto.js';
import type {
  D1DatabaseLike,
  KVStore,
  RateLimitStateResult,
  SecurityAuditChainInput,
  SecurityAuditChainRecord,
} from '../types.js';

interface KvRow {
  v: string;
  expires_at: number | null;
}

function getChanges(result: unknown): number {
  if (
    result &&
    typeof result === 'object' &&
    'meta' in result &&
    result.meta &&
    typeof result.meta === 'object' &&
    'changes' in result.meta &&
    typeof (result.meta as { changes?: unknown }).changes === 'number'
  ) {
    return (result.meta as { changes: number }).changes;
  }
  return 0;
}

const initializedDbs = new WeakSet<D1DatabaseLike>();

function isMissingSchemaError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /no such table|no such column/i.test(msg);
}

function isUniqueConstraintError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed/i.test(msg);
}

/**
 * KVStore implementation backed by Cloudflare D1 (SQLite).
 * Uses atomic SQL operations for compare-and-swap, single-use consume, rate-limit UPSERTs,
 * and fork-free hash-chained security audit logs.
 */
export class D1KVStore implements KVStore {
  constructor(private readonly db: D1DatabaseLike) {}

  private async ensureTable(): Promise<void> {
    await this.db
      .prepare(
        'CREATE TABLE IF NOT EXISTS kv_store (k TEXT PRIMARY KEY, v TEXT NOT NULL, expires_at INTEGER)',
      )
      .run();
    await this.db
      .prepare(
        'CREATE INDEX IF NOT EXISTS idx_kv_expires_at ON kv_store (expires_at)',
      )
      .run();
    await this.db
      .prepare(
        'CREATE TABLE IF NOT EXISTS rate_limits (k TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at INTEGER NOT NULL)',
      )
      .run();
    await this.db
      .prepare(
        'CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at ON rate_limits (reset_at)',
      )
      .run();
    await this.db
      .prepare(
        'CREATE TABLE IF NOT EXISTS security_audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, event TEXT NOT NULL, subject_hash TEXT NOT NULL, device_id TEXT NOT NULL, ip_hash TEXT NOT NULL, status TEXT NOT NULL, detail TEXT, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL)',
      )
      .run();
    await this.db
      .prepare(
        'CREATE INDEX IF NOT EXISTS idx_audit_subject_id ON security_audit_logs (subject_hash, id DESC)',
      )
      .run();
    await this.db
      .prepare(
        'CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_prev_hash ON security_audit_logs (prev_hash)',
      )
      .run();
  }

  /**
   * Avoids running DDL on every request (0 DDL queries on migrated production D1)
   * and never shares pending I/O promises across Cloudflare Worker requests.
   */
  private async runWithSchemaFallback<T>(op: () => Promise<T>): Promise<T> {
    if (initializedDbs.has(this.db)) {
      return op();
    }
    try {
      const res = await op();
      initializedDbs.add(this.db);
      return res;
    } catch (err) {
      if (!isMissingSchemaError(err)) {
        throw err;
      }
      await this.ensureTable();
      initializedDbs.add(this.db);
      return op();
    }
  }

  async get(key: string): Promise<string | null> {
    const row = await this.runWithSchemaFallback(() =>
      this.db
        .prepare('SELECT v, expires_at FROM kv_store WHERE k = ?1')
        .bind(key)
        .first<KvRow>(),
    );

    if (!row) return null;
    if (row.expires_at !== null && Date.now() >= row.expires_at) {
      await this.delete(key);
      return null;
    }
    return row.v;
  }

  async put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void> {
    const expiresAt =
      options?.expirationTtl !== undefined
        ? Date.now() + options.expirationTtl * 1000
        : null;

    await this.runWithSchemaFallback(() =>
      this.db
        .prepare(
          'INSERT INTO kv_store (k, v, expires_at) VALUES (?1, ?2, ?3) ON CONFLICT(k) DO UPDATE SET v = excluded.v, expires_at = excluded.expires_at',
        )
        .bind(key, value, expiresAt)
        .run(),
    );
  }

  async delete(key: string): Promise<void> {
    await this.runWithSchemaFallback(() =>
      this.db.prepare('DELETE FROM kv_store WHERE k = ?1').bind(key).run(),
    );
  }

  async putIfAbsent(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<boolean> {
    const now = Date.now();
    const expiresAt =
      options?.expirationTtl !== undefined ? now + options.expirationTtl * 1000 : null;

    const res = await this.runWithSchemaFallback(() =>
      this.db
        .prepare(
          'INSERT INTO kv_store (k, v, expires_at) VALUES (?1, ?2, ?3) ON CONFLICT(k) DO UPDATE SET v = excluded.v, expires_at = excluded.expires_at WHERE kv_store.expires_at IS NOT NULL AND kv_store.expires_at <= ?4',
        )
        .bind(key, value, expiresAt, now)
        .run(),
    );

    return getChanges(res) > 0;
  }

  async compareAndSwap(
    key: string,
    expectedValue: string,
    nextValue: string | null,
    options?: { expirationTtl?: number },
  ): Promise<boolean> {
    const now = Date.now();
    if (nextValue === null) {
      const res = await this.runWithSchemaFallback(() =>
        this.db
          .prepare(
            'DELETE FROM kv_store WHERE k = ?1 AND v = ?2 AND (expires_at IS NULL OR expires_at > ?3)',
          )
          .bind(key, expectedValue, now)
          .run(),
      );
      return getChanges(res) > 0;
    }

    const expiresAt =
      options?.expirationTtl !== undefined ? now + options.expirationTtl * 1000 : null;
    const res = await this.runWithSchemaFallback(() =>
      this.db
        .prepare(
          'UPDATE kv_store SET v = ?1, expires_at = ?2 WHERE k = ?3 AND v = ?4 AND (expires_at IS NULL OR expires_at > ?5)',
        )
        .bind(nextValue, expiresAt, key, expectedValue, now)
        .run(),
    );
    return getChanges(res) > 0;
  }

  async consumeOnce(key: string): Promise<string | null> {
    const now = Date.now();
    const row = await this.runWithSchemaFallback(() =>
      this.db
        .prepare(
          'DELETE FROM kv_store WHERE k = ?1 AND (expires_at IS NULL OR expires_at > ?2) RETURNING v',
        )
        .bind(key, now)
        .first<{ v: string }>(),
    );
    return row ? row.v : null;
  }

  async incrementRateLimit(
    key: string,
    windowSeconds: number,
    nowMs = Date.now(),
  ): Promise<RateLimitStateResult> {
    const nextResetAt = nowMs + windowSeconds * 1000;
    const row = await this.runWithSchemaFallback(() =>
      this.db
        .prepare(
          'INSERT INTO rate_limits (k, count, reset_at) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET count = CASE WHEN rate_limits.reset_at <= ?3 THEN 1 ELSE rate_limits.count + 1 END, reset_at = CASE WHEN rate_limits.reset_at <= ?3 THEN ?2 ELSE rate_limits.reset_at END RETURNING count, reset_at',
        )
        .bind(key, nextResetAt, nowMs)
        .first<{ count: number; reset_at: number }>(),
    );

    if (!row) {
      return { count: 1, resetAt: nextResetAt };
    }
    return { count: row.count, resetAt: row.reset_at };
  }

  async getRateLimit(
    key: string,
    nowMs = Date.now(),
  ): Promise<RateLimitStateResult | null> {
    const row = await this.runWithSchemaFallback(() =>
      this.db
        .prepare('SELECT count, reset_at FROM rate_limits WHERE k = ?1')
        .bind(key)
        .first<{ count: number; reset_at: number }>(),
    );
    if (!row) return null;
    if (row.reset_at <= nowMs) {
      await this.resetRateLimit(key);
      return null;
    }
    return { count: row.count, resetAt: row.reset_at };
  }

  async resetRateLimit(key: string): Promise<void> {
    await this.runWithSchemaFallback(() =>
      this.db.prepare('DELETE FROM rate_limits WHERE k = ?1').bind(key).run(),
    );
  }

  async appendAuditChain(entry: SecurityAuditChainInput): Promise<void> {
    await this.runWithSchemaFallback(async () => {
      for (let attempt = 0; attempt < 20; attempt++) {
        const last = await this.db
          .prepare('SELECT entry_hash FROM security_audit_logs ORDER BY id DESC LIMIT 1')
          .first<{ entry_hash: string }>();
        const prevHash = last?.entry_hash ?? 'GENESIS';
        const payload = JSON.stringify([
          prevHash,
          entry.timestamp,
          entry.event,
          entry.subjectHash,
          entry.deviceId,
          entry.ipHash,
          entry.status,
          entry.detail ?? '',
        ]);
        const entryHash = await sha256Hex(payload);
        try {
          const res = await this.db
            .prepare(
              "INSERT INTO security_audit_logs (ts, event, subject_hash, device_id, ip_hash, status, detail, prev_hash, entry_hash) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 WHERE COALESCE((SELECT entry_hash FROM security_audit_logs ORDER BY id DESC LIMIT 1), 'GENESIS') = ?8",
            )
            .bind(
              entry.timestamp,
              entry.event,
              entry.subjectHash,
              entry.deviceId,
              entry.ipHash,
              entry.status,
              entry.detail ?? null,
              prevHash,
              entryHash,
            )
            .run();
          if (getChanges(res) > 0) {
            return;
          }
        } catch (err) {
          if (!isUniqueConstraintError(err)) {
            throw err;
          }
        }
        const waitMs = Math.min(50, 4 + Math.floor(Math.random() * (6 + attempt * 2)));
        await new Promise((resolve) => setTimeout(resolve, waitMs));
      }
      throw new Error('Failed to append audit chain entry after concurrent retries');
    });
  }

  async listAuditChain(
    limit = 50,
    options?: { subjectHash?: string },
  ): Promise<SecurityAuditChainRecord[]> {
    const safeLimit = Math.min(200, Math.max(1, Math.floor(limit)));
    type AuditRow = {
      id: number;
      ts: string;
      event: string;
      subject_hash: string;
      device_id: string;
      ip_hash: string;
      status: 'SUCCESS' | 'FAILURE' | 'ALERT';
      detail: string | null;
      prev_hash: string;
      entry_hash: string;
    };
    const res = await this.runWithSchemaFallback(() =>
      options?.subjectHash
        ? this.db
            .prepare(
              'SELECT id, ts, event, subject_hash, device_id, ip_hash, status, detail, prev_hash, entry_hash FROM security_audit_logs WHERE subject_hash = ?1 ORDER BY id DESC LIMIT ?2',
            )
            .bind(options.subjectHash, safeLimit)
            .all<AuditRow>()
        : this.db
            .prepare(
              'SELECT id, ts, event, subject_hash, device_id, ip_hash, status, detail, prev_hash, entry_hash FROM security_audit_logs ORDER BY id DESC LIMIT ?1',
            )
            .bind(safeLimit)
            .all<AuditRow>(),
    );

    return res.results.map((r) => ({
      id: r.id,
      timestamp: r.ts,
      event: r.event,
      subjectHash: r.subject_hash,
      deviceId: r.device_id,
      ipHash: r.ip_hash,
      status: r.status,
      detail: r.detail ?? undefined,
      prevHash: r.prev_hash,
      entryHash: r.entry_hash,
    }));
  }

  async list(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }> {
    const now = Date.now();
    if (options?.prefix) {
      const escaped = options.prefix.replace(/[\\%_]/g, '\\$&');
      const res = await this.runWithSchemaFallback(() =>
        this.db
          .prepare(
            "SELECT k FROM kv_store WHERE k LIKE ?1 ESCAPE '\\' AND (expires_at IS NULL OR expires_at > ?2)",
          )
          .bind(`${escaped}%`, now)
          .all<{ k: string }>(),
      );
      return { keys: res.results.map((r) => ({ name: r.k })) };
    }

    const res = await this.runWithSchemaFallback(() =>
      this.db
        .prepare('SELECT k FROM kv_store WHERE expires_at IS NULL OR expires_at > ?1')
        .bind(now)
        .all<{ k: string }>(),
    );
    return { keys: res.results.map((r) => ({ name: r.k })) };
  }

  async pruneExpired(nowMs = Date.now()): Promise<void> {
    await this.runWithSchemaFallback(async () => {
      await this.db
        .prepare('DELETE FROM kv_store WHERE expires_at IS NOT NULL AND expires_at <= ?1')
        .bind(nowMs)
        .run();
      await this.db
        .prepare('DELETE FROM rate_limits WHERE reset_at <= ?1')
        .bind(nowMs)
        .run();
    });
  }
}
