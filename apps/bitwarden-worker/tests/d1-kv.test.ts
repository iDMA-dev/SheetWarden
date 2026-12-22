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

interface FakeRateRow {
  k: string;
  count: number;
  reset_at: number;
}

interface FakeAuditRow {
  id: number;
  ts: string;
  event: string;
  subject_hash: string;
  device_id: string;
  ip_hash: string;
  status: string;
  detail: string | null;
  prev_hash: string;
  entry_hash: string;
}

class FakeD1Database implements D1DatabaseLike {
  public readonly rows = new Map<string, FakeRow>();
  public readonly rateLimits = new Map<string, FakeRateRow>();
  public readonly auditLogs: FakeAuditRow[] = [];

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
        if (q.startsWith('DELETE FROM kv_store WHERE k = ?1 AND (expires_at IS NULL OR expires_at > ?2) RETURNING v')) {
          const key = String(bound[0]);
          const now = Number(bound[1]);
          const row = db.rows.get(key);
          if (!row || (row.expires_at !== null && row.expires_at <= now)) {
            return { results: [] };
          }
          db.rows.delete(key);
          return { results: [{ v: row.v }] as T[] };
        }
        if (q.startsWith('INSERT INTO rate_limits')) {
          const k = String(bound[0]);
          const nextResetAt = Number(bound[1]);
          const nowMs = Number(bound[2]);
          const existing = db.rateLimits.get(k);
          let next: FakeRateRow;
          if (!existing || existing.reset_at <= nowMs) {
            next = { k, count: 1, reset_at: nextResetAt };
          } else {
            next = { k, count: existing.count + 1, reset_at: existing.reset_at };
          }
          db.rateLimits.set(k, next);
          return {
            results: [{ count: next.count, reset_at: next.reset_at }] as T[],
          };
        }
        if (q.startsWith('SELECT count, reset_at FROM rate_limits WHERE k =')) {
          const row = db.rateLimits.get(String(bound[0]));
          return {
            results: row ? ([{ count: row.count, reset_at: row.reset_at }] as T[]) : [],
          };
        }
        if (q.startsWith('SELECT entry_hash FROM security_audit_logs')) {
          const last = db.auditLogs[db.auditLogs.length - 1];
          return {
            results: last ? ([{ entry_hash: last.entry_hash }] as T[]) : [],
          };
        }
        if (q.startsWith('SELECT id, ts, event') && q.includes('WHERE subject_hash =')) {
          const subjectHash = String(bound[0]);
          const limit = Number(bound[1]);
          return {
            results: [...db.auditLogs]
              .reverse()
              .filter((r) => r.subject_hash === subjectHash)
              .slice(0, limit) as T[],
          };
        }
        if (q.startsWith('SELECT id, ts, event')) {
          const limit = Number(bound[0]);
          return {
            results: [...db.auditLogs].reverse().slice(0, limit) as T[],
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
          return { success: true, meta: { changes: 0 } };
        }
        if (q.includes('ON CONFLICT(k) DO UPDATE') && q.includes('WHERE kv_store.expires_at IS NOT NULL')) {
          const k = String(bound[0]);
          const v = String(bound[1]);
          const expires_at =
            bound[2] === null || bound[2] === undefined ? null : Number(bound[2]);
          const now = Number(bound[3]);
          const existing = db.rows.get(k);
          if (!existing || (existing.expires_at !== null && existing.expires_at <= now)) {
            db.rows.set(k, { k, v, expires_at });
            return { success: true, meta: { changes: 1 } };
          }
          return { success: true, meta: { changes: 0 } };
        }
        if (q.startsWith('INSERT INTO kv_store')) {
          const k = String(bound[0]);
          const v = String(bound[1]);
          const expires_at =
            bound[2] === null || bound[2] === undefined ? null : Number(bound[2]);
          db.rows.set(k, { k, v, expires_at });
          return { success: true, meta: { changes: 1 } };
        }
        if (q.startsWith('UPDATE kv_store SET v = ?1')) {
          const nextV = String(bound[0]);
          const expires_at =
            bound[1] === null || bound[1] === undefined ? null : Number(bound[1]);
          const k = String(bound[2]);
          const expectedV = String(bound[3]);
          const now = Number(bound[4]);
          const existing = db.rows.get(k);
          if (
            !existing ||
            existing.v !== expectedV ||
            (existing.expires_at !== null && existing.expires_at <= now)
          ) {
            return { success: true, meta: { changes: 0 } };
          }
          db.rows.set(k, { k, v: nextV, expires_at });
          return { success: true, meta: { changes: 1 } };
        }
        if (q.startsWith('DELETE FROM kv_store WHERE k = ?1 AND v = ?2')) {
          const k = String(bound[0]);
          const expectedV = String(bound[1]);
          const now = Number(bound[2]);
          const existing = db.rows.get(k);
          if (
            !existing ||
            existing.v !== expectedV ||
            (existing.expires_at !== null && existing.expires_at <= now)
          ) {
            return { success: true, meta: { changes: 0 } };
          }
          db.rows.delete(k);
          return { success: true, meta: { changes: 1 } };
        }
        if (q.startsWith('DELETE FROM kv_store WHERE k =')) {
          const existed = db.rows.delete(String(bound[0]));
          return { success: true, meta: { changes: existed ? 1 : 0 } };
        }
        if (q.startsWith('DELETE FROM kv_store WHERE expires_at IS NOT NULL')) {
          const now = Number(bound[0]);
          let changes = 0;
          for (const [k, row] of db.rows.entries()) {
            if (row.expires_at !== null && row.expires_at <= now) {
              db.rows.delete(k);
              changes += 1;
            }
          }
          return { success: true, meta: { changes } };
        }
        if (q.startsWith('DELETE FROM rate_limits WHERE k =')) {
          const existed = db.rateLimits.delete(String(bound[0]));
          return { success: true, meta: { changes: existed ? 1 : 0 } };
        }
        if (q.startsWith('DELETE FROM rate_limits WHERE reset_at <=')) {
          const now = Number(bound[0]);
          let changes = 0;
          for (const [k, row] of db.rateLimits.entries()) {
            if (row.reset_at <= now) {
              db.rateLimits.delete(k);
              changes += 1;
            }
          }
          return { success: true, meta: { changes } };
        }
        if (q.startsWith('INSERT INTO security_audit_logs')) {
          const expectedPrev = String(bound[7]);
          const lastPrev = db.auditLogs[db.auditLogs.length - 1]?.entry_hash ?? 'GENESIS';
          if (q.includes('WHERE COALESCE(') && lastPrev !== expectedPrev) {
            return { success: true, meta: { changes: 0 } };
          }
          db.auditLogs.push({
            id: db.auditLogs.length + 1,
            ts: String(bound[0]),
            event: String(bound[1]),
            subject_hash: String(bound[2]),
            device_id: String(bound[3]),
            ip_hash: String(bound[4]),
            status: String(bound[5]),
            detail: bound[6] === null ? null : String(bound[6]),
            prev_hash: expectedPrev,
            entry_hash: String(bound[8]),
          });
          return { success: true, meta: { changes: 1 } };
        }
        throw new Error(`Unsupported FakeD1 SQL: ${q}`);
      },
    };

    return stmt;
  }
}

describe('Cloudflare D1 (D1KVStore) State Store', () => {
  it('supports put, get, TTL expiration, prefix listing with LIKE escaping, delete, atomic CAS/consumeOnce/putIfAbsent, rate_limits, audit chain, and pruneExpired', async () => {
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

    // Atomic putIfAbsent
    expect(await store.putIfAbsent('bw:once:k1', 'v1', { expirationTtl: 60 })).toBe(true);
    expect(await store.putIfAbsent('bw:once:k1', 'v2', { expirationTtl: 60 })).toBe(false);
    expect(await store.get('bw:once:k1')).toBe('v1');

    // Atomic compareAndSwap
    expect(await store.compareAndSwap('bw:once:k1', 'wrong', 'v2')).toBe(false);
    expect(await store.compareAndSwap('bw:once:k1', 'v1', 'v2')).toBe(true);
    expect(await store.get('bw:once:k1')).toBe('v2');

    // Atomic consumeOnce
    expect(await store.consumeOnce('bw:once:k1')).toBe('v2');
    expect(await store.consumeOnce('bw:once:k1')).toBeNull();

    // Atomic rate limits
    const r1 = await store.incrementRateLimit('bw:rl:test', 60, 1_000_000);
    const r2 = await store.incrementRateLimit('bw:rl:test', 60, 1_001_000);
    expect(r1.count).toBe(1);
    expect(r2.count).toBe(2);

    // Hash-chained audit logs
    await store.appendAuditChain({
      timestamp: '2026-12-17T00:00:00Z',
      event: 'LOGIN_OK',
      subjectHash: 'usr:abc',
      deviceId: 'dev_1',
      ipHash: 'ip1',
      status: 'SUCCESS',
    });
    await store.appendAuditChain({
      timestamp: '2026-12-17T00:01:00Z',
      event: 'PASSWORD_CHANGED',
      subjectHash: 'usr:abc',
      deviceId: 'dev_1',
      ipHash: 'ip1',
      status: 'SUCCESS',
    });
    const chain = await store.listAuditChain(10);
    expect(chain).toHaveLength(2);
    expect(chain[0]!.prevHash).toBe(chain[1]!.entryHash);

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
    expect(authStart.headers.get('Set-Cookie')).toContain('__Host-hugo_oauth_bind=');
  });
});
