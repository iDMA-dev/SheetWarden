import type { Context, MiddlewareHandler } from 'hono';

export class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds maximum allowed size of ${maxBytes} bytes`);
    this.name = 'PayloadTooLargeError';
  }
}

export class InvalidJsonPayloadError extends Error {
  constructor(message = 'Invalid JSON payload') {
    super(message);
    this.name = 'InvalidJsonPayloadError';
  }
}

const RAW_BODY_VAR = '__boundedRawBody';
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function assertSafeJsonObject(value: unknown, depth = 0, maxDepth = 16): void {
  if (depth > maxDepth) {
    throw new InvalidJsonPayloadError('JSON nesting depth exceeds limit');
  }
  if (value === null || typeof value !== 'object') {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertSafeJsonObject(item, depth + 1, maxDepth);
    }
    return;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new InvalidJsonPayloadError('Invalid object prototype');
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new InvalidJsonPayloadError(`Forbidden key '${key}' in payload`);
    }
    assertSafeJsonObject((value as Record<string, unknown>)[key], depth + 1, maxDepth);
  }
}

export function safeJsonParse(rawText: string, maxDepth = 16): unknown {
  const parsed: unknown = JSON.parse(rawText, (key, val) => {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new InvalidJsonPayloadError(`Forbidden key '${key}' in JSON`);
    }
    return val;
  });
  assertSafeJsonObject(parsed, 0, maxDepth);
  return parsed;
}

export async function readStreamWithLimit(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<string> {
  if (!body) return '';
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(combined);
  } catch {
    throw new InvalidJsonPayloadError('Invalid UTF-8 request body');
  }
}

/**
 * Streaming request body size limiter that runs BEFORE any JSON or Zod parsing.
 * Enforces Content-Length fast-fail AND exact byte counting on the stream even when
 * Content-Length is missing or spoofed.
 */
export function enforceBodyLimit(maxBytes: number): MiddlewareHandler {
  return async (c, next) => {
    const contentLengthHeader = c.req.header('Content-Length');
    if (contentLengthHeader !== undefined) {
      const trimmed = contentLengthHeader.trim();
      if (!/^\d+$/.test(trimmed)) {
        return c.json({ error: 'Invalid Content-Length header' }, 400);
      }
      const declared = Number(trimmed);
      if (!Number.isFinite(declared) || declared > maxBytes) {
        return c.json(
          {
            error: 'PAYLOAD_TOO_LARGE',
            message: `Request body exceeds maximum allowed size of ${maxBytes} bytes`,
          },
          413,
        );
      }
    }

    try {
      const rawText = await readStreamWithLimit(c.req.raw.body, maxBytes);
      c.set(RAW_BODY_VAR as never, rawText as never);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return c.json(
          {
            error: 'PAYLOAD_TOO_LARGE',
            message: err.message,
          },
          413,
        );
      }
      return c.json({ error: 'BAD_REQUEST', message: 'Invalid UTF-8 request body' }, 400);
    }

    await next();
  };
}

export async function readBoundedText(c: Context, maxBytes = 64 * 1024): Promise<string> {
  const cached = c.get(RAW_BODY_VAR as never) as string | undefined;
  if (typeof cached === 'string') {
    return cached;
  }
  const contentLengthHeader = c.req.header('Content-Length');
  if (contentLengthHeader !== undefined) {
    const declared = Number(contentLengthHeader.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
  }
  const text = await readStreamWithLimit(c.req.raw.body, maxBytes);
  c.set(RAW_BODY_VAR as never, text as never);
  return text;
}

export async function readBoundedJson(c: Context, maxBytes = 64 * 1024): Promise<unknown> {
  const raw = await readBoundedText(c, maxBytes);
  if (!raw.trim()) {
    throw new InvalidJsonPayloadError('Empty JSON body');
  }
  try {
    return safeJsonParse(raw);
  } catch (err) {
    if (err instanceof InvalidJsonPayloadError) throw err;
    throw new InvalidJsonPayloadError('Invalid JSON body');
  }
}
