import { randomInt } from './encoding.js';

/**
 * Unambiguous 29-character alphabet (omits 0, O, 1, I, L) for human readability
 * when printing or typing the Emergency Kit Secret Key.
 * 30 characters * log2(29) ≈ 145.7 bits of entropy.
 */
const SECRET_KEY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
const SECRET_KEY_PREFIX = 'HP1';
const GROUP_COUNT = 5;
const GROUP_LEN = 6;
const TOTAL_BODY_CHARS = GROUP_COUNT * GROUP_LEN;

export function generateSecretKey(): string {
  const chars: string[] = [];
  for (let i = 0; i < TOTAL_BODY_CHARS; i++) {
    chars.push(SECRET_KEY_ALPHABET[randomInt(SECRET_KEY_ALPHABET.length)]!);
  }
  const groups: string[] = [SECRET_KEY_PREFIX];
  for (let g = 0; g < GROUP_COUNT; g++) {
    groups.push(chars.slice(g * GROUP_LEN, (g + 1) * GROUP_LEN).join(''));
  }
  return groups.join('-');
}

export function normalizeSecretKey(input: string): string {
  const compact = input.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!compact.startsWith(SECRET_KEY_PREFIX)) {
    throw new Error('Invalid Secret Key prefix (expected HP1)');
  }
  const body = compact.slice(SECRET_KEY_PREFIX.length);
  if (body.length !== TOTAL_BODY_CHARS) {
    throw new Error(`Invalid Secret Key length (expected ${TOTAL_BODY_CHARS} body characters)`);
  }
  for (let i = 0; i < body.length; i++) {
    if (!SECRET_KEY_ALPHABET.includes(body[i]!)) {
      throw new Error(`Invalid character in Secret Key: ${body[i]}`);
    }
  }
  const groups: string[] = [SECRET_KEY_PREFIX];
  for (let g = 0; g < GROUP_COUNT; g++) {
    groups.push(body.slice(g * GROUP_LEN, (g + 1) * GROUP_LEN));
  }
  return groups.join('-');
}

export function validateSecretKey(input: string): boolean {
  try {
    normalizeSecretKey(input);
    return true;
  } catch {
    return false;
  }
}
