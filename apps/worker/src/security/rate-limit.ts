import type { KVStore } from '../types.js';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export interface RateLimitBucketSpec {
  key: string;
  maxAttempts: number;
  windowSeconds: number;
  resetOnSuccess?: boolean;
}

export async function checkRateLimit(
  kv: KVStore,
  key: string,
  maxAttempts: number,
  nowMs = Date.now(),
): Promise<RateLimitResult> {
  if (kv.getRateLimit) {
    const state = await kv.getRateLimit(key, nowMs);
    if (!state || state.resetAt <= nowMs) {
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
  }

  const raw = await kv.get(key);
  if (!raw) return { allowed: true, remaining: maxAttempts, retryAfterSeconds: 0 };
  try {
    const state = JSON.parse(raw) as { count: number; resetAt: number };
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
  if (kv.incrementRateLimit) {
    return (await kv.incrementRateLimit(key, windowSeconds, nowMs)).count;
  }
  const raw = await kv.get(key);
  let state = { count: 0, resetAt: nowMs + windowSeconds * 1000 };
  if (raw) {
    try {
      const existing = JSON.parse(raw) as { count: number; resetAt: number };
      if (existing.resetAt > nowMs) state = existing;
    } catch {
      // ignore
    }
  }
  state.count += 1;
  const ttl = Math.max(60, Math.ceil((state.resetAt - nowMs) / 1000));
  await kv.put(key, JSON.stringify(state), { expirationTtl: ttl });
  return state.count;
}

export async function resetRateLimit(kv: KVStore, key: string): Promise<void> {
  if (kv.resetRateLimit) {
    await kv.resetRateLimit(key);
    return;
  }
  await kv.delete(key);
}

export async function checkRateLimitBuckets(
  kv: KVStore,
  buckets: RateLimitBucketSpec[],
  nowMs = Date.now(),
): Promise<RateLimitResult> {
  let minRemaining = Number.POSITIVE_INFINITY;
  let maxRetryAfter = 0;

  for (const b of buckets) {
    const res = await checkRateLimit(kv, b.key, b.maxAttempts, nowMs);
    if (!res.allowed) maxRetryAfter = Math.max(maxRetryAfter, res.retryAfterSeconds);
    minRemaining = Math.min(minRemaining, res.remaining);
  }
  if (maxRetryAfter > 0) {
    return { allowed: false, remaining: 0, retryAfterSeconds: maxRetryAfter };
  }
  return {
    allowed: true,
    remaining: Number.isFinite(minRemaining) ? minRemaining : 0,
    retryAfterSeconds: 0,
  };
}

export async function recordRateLimitFailureBuckets(
  kv: KVStore,
  buckets: RateLimitBucketSpec[],
  nowMs = Date.now(),
): Promise<void> {
  await Promise.all(
    buckets.map((b) => recordRateLimitFailure(kv, b.key, b.windowSeconds, nowMs)),
  );
}

export async function resetRateLimitBucketsOnSuccess(
  kv: KVStore,
  buckets: RateLimitBucketSpec[],
): Promise<void> {
  await Promise.all(
    buckets.filter((b) => b.resetOnSuccess).map((b) => resetRateLimit(kv, b.key)),
  );
}

export async function consumeRateLimitBucket(
  kv: KVStore,
  key: string,
  maxAttempts: number,
  windowSeconds: number,
  nowMs = Date.now(),
): Promise<RateLimitResult> {
  const count = await recordRateLimitFailure(kv, key, windowSeconds, nowMs);
  if (count > maxAttempts) {
    const state = kv.getRateLimit ? await kv.getRateLimit(key, nowMs) : null;
    const retryAfter = state
      ? Math.max(1, Math.ceil((state.resetAt - nowMs) / 1000))
      : windowSeconds;
    return { allowed: false, remaining: 0, retryAfterSeconds: retryAfter };
  }
  return {
    allowed: true,
    remaining: Math.max(0, maxAttempts - count),
    retryAfterSeconds: 0,
  };
}
