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
  /** Only `ipAccount` buckets should be cleared on authentication success */
  resetOnSuccess?: boolean;
}

export async function checkRateLimit(
  kv: KVStore,
  key: string,
  maxAttempts: number,
  nowMs = Date.now(),
): Promise<RateLimitResult> {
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

export async function recordRateLimitFailure(
  kv: KVStore,
  key: string,
  windowSeconds: number,
  nowMs = Date.now(),
): Promise<number> {
  const res = await kv.incrementRateLimit(key, windowSeconds, nowMs);
  return res.count;
}

export async function resetRateLimit(kv: KVStore, key: string): Promise<void> {
  await kv.resetRateLimit(key);
}

export async function checkRateLimitBuckets(
  kv: KVStore,
  buckets: RateLimitBucketSpec[],
  nowMs = Date.now(),
): Promise<RateLimitResult> {
  let minRemaining = Number.POSITIVE_INFINITY;
  let maxRetryAfter = 0;

  for (const bucket of buckets) {
    const res = await checkRateLimit(kv, bucket.key, bucket.maxAttempts, nowMs);
    if (!res.allowed) {
      maxRetryAfter = Math.max(maxRetryAfter, res.retryAfterSeconds);
    }
    minRemaining = Math.min(minRemaining, res.remaining);
  }

  if (maxRetryAfter > 0) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: maxRetryAfter,
    };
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

/**
 * Consumes a request-quota bucket atomically BEFORE handling the endpoint
 * (used for prelogin, OAuth start, verification email issue, etc.).
 */
export async function consumeRateLimitBucket(
  kv: KVStore,
  key: string,
  maxAttempts: number,
  windowSeconds: number,
  nowMs = Date.now(),
): Promise<RateLimitResult> {
  const res = await kv.incrementRateLimit(key, windowSeconds, nowMs);
  if (res.count > maxAttempts) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((res.resetAt - nowMs) / 1000)),
    };
  }
  return {
    allowed: true,
    remaining: Math.max(0, maxAttempts - res.count),
    retryAfterSeconds: 0,
  };
}
