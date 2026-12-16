import { describe, expect, it } from 'vitest';
import { bytesToBase64, randomBytes } from '@hugo-pass/crypto-core';
import {
  D1KVStore,
  createBitwardenApp,
  type BitwardenWorkerEnv,
  type D1DatabaseLike,
  type D1PreparedStatementLike,
} from '../src/index.js';

interface FakeRow {
  k: string;
  v: string;
  expires_at: number | null;
}

class FakeD1Database implements D1DatabaseLike {
  public readonly rows = new Map<string, FakeRow>();

  prepare(query: string): D1PreparedStatementLike {
    const db = this;
    let bound: unknown[] = [];

    const stmt: D1PreparedStatementLike = {
      bind(...values: unknown[]) {
        bound = values;
        return stmt;
      },
      async first<T>() {
        const res = await stmt.all<T>();
        return res.results[0] ?? null;
      },
      async all<T>() {
        const q = query.trim();
        if (q.startsWith('SELECT v, expires_at FROM kv_store WHERE k =')) {
          const key = String(bound[0]);
          const row = db.rows.get(key);
          return {
            results: row ? ([{ v: row.v, expires_at: row.expires_at }] as T[]) : [],
          };
        }
        if (q.startsWith('SELECT k FROM kv_store WHERE k LIKE')) {
          const rawPattern = String(bound[0]).replace(/%$/, '').replace(/\\(.)/g, '$1');
          const now = Number(bound[1]);
          const matched: Array<{ k: string }> = [];
          for (const row of db.rows.values()) {
            if (
              row.k.startsWith(rawPattern) &&
              (row.expires_at === null || row.expires_at > now)
            ) {
              matched.push({ k: row.k });
            }
          }
          return { results: matched as T[] };
        }
        if (q.startsWith('SELECT k FROM kv_store WHERE expires_at IS NULL')) {
          const now = Number(bound[0]);
          const matched: Array<{ k: string }> = [];
          for (const row of db.rows.values()) {
            if (row.expires_at === null || row.expires_at > now) {
              matched.push({ k: row.k });
            }
          }
          return { results: matched as T[] };
        }
        return { results: [] };
      },
      async run() {
        const q = query.trim();
        if (q.startsWith('CREATE TABLE') || q.startsWith('CREATE INDEX')) {
          return { success: true };
        }
        if (q.startsWith('INSERT INTO kv_store')) {
          const k = String(bound[0]);
          const v = String(bound[1]);
          const expires_at =
            bound[2] === null || bound[2] === undefined ? null : Number(bound[2]);
          db.rows.set(k, { k, v, expires_at });
          return { success: true };
        }
        if (q.startsWith('DELETE FROM kv_store WHERE k =')) {
          db.rows.delete(String(bound[0]));
          return { success: true };
        }
        if (q.startsWith('DELETE FROM kv_store WHERE expires_at IS NOT NULL')) {
          const now = Number(bound[0]);
          for (const [k, row] of db.rows.entries()) {
            if (row.expires_at !== null && row.expires_at <= now) {
              db.rows.delete(k);
            }
          }
          return { success: true };
        }
        throw new Error(`Unsupported FakeD1 SQL: ${q}`);
      },
    };

    return stmt;
  }
}

describe('Cloudflare D1 (D1KVStore) State Store', () => {
  it('supports put, get, TTL expiration, prefix listing with LIKE escaping, delete, and pruneExpired', async () => {
    const db = new FakeD1Database();
    const store = new D1KVStore(db);

    await store.put('bw:device:dev_1', 'session-1');
    await store.put('bw:device:dev_2', 'session-2');
    await store.put('bw:other:100%_test', 'special-char');

    expect(await store.get('bw:device:dev_1')).toBe('session-1');
    expect((await store.list({ prefix: 'bw:device:' })).keys.map((k) => k.name).sort()).toEqual([
      'bw:device:dev_1',
      'bw:device:dev_2',
    ]);
    expect((await store.list({ prefix: 'bw:other:100%_' })).keys).toEqual([
      { name: 'bw:other:100%_test' },
    ]);

    // Expired entry
    const realNow = Date.now;
    const t0 = 1_734_200_000_000;
    Date.now = () => t0;
    try {
      await store.put('bw:oauth:state:abc', '1', { expirationTtl: 10 });
      expect(await store.get('bw:oauth:state:abc')).toBe('1');

      Date.now = () => t0 + 15_000;
      expect(await store.get('bw:oauth:state:abc')).toBeNull();

      await store.put('bw:totp:used:u1:100', '1', { expirationTtl: 30 });
      await store.pruneExpired(t0 + 60_000);
      expect(db.rows.has('bw:totp:used:u1:100')).toBe(false);
    } finally {
      Date.now = realNow;
    }

    await store.delete('bw:device:dev_1');
    expect(await store.get('bw:device:dev_1')).toBeNull();
  });

  it('runs createBitwardenApp with BW_DB (Cloudflare D1) and no BW_KV', async () => {
    const db = new FakeD1Database();
    const env: BitwardenWorkerEnv = {
      BW_DB: db,
      JWT_SECRET: 'd1-integration-jwt-secret-at-least-32-chars',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      GOOGLE_OAUTH_CLIENT_ID: 'd1-client-id',
      GOOGLE_OAUTH_CLIENT_SECRET: 'd1-client-secret',
    };

    const app = createBitwardenApp();

    const authStart = await app.request('https://bw.hugo.test/portal/auth/google', {}, env);
    expect(authStart.status).toBe(302);
    const location = new URL(authStart.headers.get('Location')!);
    const state = location.searchParams.get('state')!;
    expect(state).toBeTruthy();
    expect(db.rows.has(`bw:oauth:state:${state}`)).toBe(true);
  });
});
