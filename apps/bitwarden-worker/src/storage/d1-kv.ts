import type { D1DatabaseLike, KVStore } from '../types.js';

interface KvRow {
  v: string;
  expires_at: number | null;
}

/**
 * KVStore implementation backed by Cloudflare D1 (SQLite).
 * Uses primary-key lookups (1 row scanned per get) to maximize Free Tier headroom
 * (5M reads/day, 100k writes/day vs KV's 1k writes/day).
 */
export class D1KVStore implements KVStore {
  private schemaReady: Promise<void> | null = null;

  constructor(private readonly db: D1DatabaseLike) {}

  private ensureTable(): Promise<void> {
    if (!this.schemaReady) {
      this.schemaReady = (async () => {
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
      })();
    }
    return this.schemaReady;
  }

  async get(key: string): Promise<string | null> {
    await this.ensureTable();
    const row = await this.db
      .prepare('SELECT v, expires_at FROM kv_store WHERE k = ?1')
      .bind(key)
      .first<KvRow>();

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
    await this.ensureTable();
    const expiresAt =
      options?.expirationTtl !== undefined
        ? Date.now() + options.expirationTtl * 1000
        : null;

    await this.db
      .prepare(
        'INSERT INTO kv_store (k, v, expires_at) VALUES (?1, ?2, ?3) ON CONFLICT(k) DO UPDATE SET v = excluded.v, expires_at = excluded.expires_at',
      )
      .bind(key, value, expiresAt)
      .run();
  }

  async delete(key: string): Promise<void> {
    await this.ensureTable();
    await this.db.prepare('DELETE FROM kv_store WHERE k = ?1').bind(key).run();
  }

  async list(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }> {
    await this.ensureTable();
    const now = Date.now();
    if (options?.prefix) {
      const escaped = options.prefix.replace(/[\\%_]/g, '\\$&');
      const res = await this.db
        .prepare(
          "SELECT k FROM kv_store WHERE k LIKE ?1 ESCAPE '\\' AND (expires_at IS NULL OR expires_at > ?2)",
        )
        .bind(`${escaped}%`, now)
        .all<{ k: string }>();
      return { keys: res.results.map((r) => ({ name: r.k })) };
    }

    const res = await this.db
      .prepare('SELECT k FROM kv_store WHERE expires_at IS NULL OR expires_at > ?1')
      .bind(now)
      .all<{ k: string }>();
    return { keys: res.results.map((r) => ({ name: r.k })) };
  }

  async pruneExpired(nowMs = Date.now()): Promise<void> {
    await this.ensureTable();
    await this.db
      .prepare('DELETE FROM kv_store WHERE expires_at IS NOT NULL AND expires_at <= ?1')
      .bind(nowMs)
      .run();
  }
}
