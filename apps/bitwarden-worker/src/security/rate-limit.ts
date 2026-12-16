import type { KVStore } from '../types.js';

interface RateLimitState {
  count: number;
  resetAt: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export async function checkRateLimit(
  kv: KVStore,
  key: string,
  maxAttempts: number,
  nowMs = Date.now(),
): Promise<RateLimitResult> {
  const raw = await kv.get(key);
  if (!raw) {
    return { allowed: true, remaining: maxAttempts, retryAfterSeconds: 0 };
  }
  try {
    const state = JSON.parse(raw) as RateLimitState;
    if (state.resetAt <= nowMs) {
      return { allowed: true, remaining: maxAttempts, retryAfterSeconds: 0 };
    }
    if (state.count >= maxAttempts) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil((state.resetAt - nowMs) / 1000)),
      };
    }
    return {
      allowed: true,
      remaining: Math.max(0, maxAttempts - state.count),
      retryAfterSeconds: 0,
    };
  } catch {
    return { allowed: true, remaining: maxAttempts, retryAfterSeconds: 0 };
  }
}

export async function recordRateLimitFailure(
  kv: KVStore,
  key: string,
  windowSeconds: number,
  nowMs = Date.now(),
): Promise<number> {
  const raw = await kv.get(key);
  let state: RateLimitState = {
    count: 0,
    resetAt: nowMs + windowSeconds * 1000,
  };
  if (raw) {
    try {
      const existing = JSON.parse(raw) as RateLimitState;
      if (existing.resetAt > nowMs) {
        state = existing;
      }
    } catch {
      // ignore corrupted entry
    }
  }
  state.count += 1;
  const ttl = Math.max(60, Math.ceil((state.resetAt - nowMs) / 1000));
  await kv.put(key, JSON.stringify(state), { expirationTtl: ttl });
  return state.count;
}

export async function resetRateLimit(kv: KVStore, key: string): Promise<void> {
  await kv.delete(key);
}
