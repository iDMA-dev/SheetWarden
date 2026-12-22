import { sha256Hex } from './crypto.js';
import type { BwDeviceRecord, KVStore, RefreshTokenIndexRecord } from '../types.js';

export function deviceRecordKey(userId: string, deviceIdentifier: string): string {
  return `bw:device:${userId}:${deviceIdentifier}`;
}

export function refreshTokenIndexKey(refreshTokenHash: string): string {
  return `bw:rt:${refreshTokenHash}`;
}

export function refreshTokenUsedKey(refreshTokenHash: string): string {
  return `bw:rt_used:${refreshTokenHash}`;
}

export function remembered2faKey(userId: string, deviceIdentifier: string): string {
  return `bw:2fa:remember:${userId}:${deviceIdentifier}`;
}

export async function deleteRefreshIndexIfPresent(
  kv: KVStore,
  refreshTokenHash: string | undefined,
): Promise<void> {
  if (!refreshTokenHash) return;
  await kv.delete(refreshTokenIndexKey(refreshTokenHash));
}

export async function clearRememberedTwoFactor(
  kv: KVStore,
  userId: string,
): Promise<number> {
  if (!kv.list) return 0;
  const listed = await kv.list({ prefix: `bw:2fa:remember:${userId}:` });
  await Promise.all(listed.keys.map((k) => kv.delete(k.name)));
  return listed.keys.length;
}

export async function revokeDeviceRecord(
  kv: KVStore,
  deviceKey: string,
  device: BwDeviceRecord,
  ttlSeconds: number,
): Promise<void> {
  await Promise.all([
    deleteRefreshIndexIfPresent(kv, device.refreshTokenHash),
    deleteRefreshIndexIfPresent(kv, device.previousRefreshTokenHash),
    kv.put(
      deviceKey,
      JSON.stringify({
        ...device,
        revoked: true,
        lastUsedAt: Date.now(),
      } satisfies BwDeviceRecord),
      { expirationTtl: ttlSeconds },
    ),
  ]);
}

/**
 * Revokes a device record ONLY if its current `tokenFamilyId` matches `expectedFamilyId`,
 * preventing an old token family replay/race from revoking a freshly logged-in session
 * on the same `deviceIdentifier`.
 */
export async function revokeDeviceFamilyIfMatching(
  kv: KVStore,
  deviceKey: string,
  expectedFamilyId: string,
  ttlSeconds: number,
): Promise<boolean> {
  for (let attempt = 0; attempt < 4; attempt++) {
    const raw = await kv.get(deviceKey);
    if (!raw) return false;
    let dev: BwDeviceRecord;
    try {
      dev = JSON.parse(raw) as BwDeviceRecord;
    } catch {
      return false;
    }
    if (dev.tokenFamilyId !== expectedFamilyId) {
      return false;
    }
    const nextJson = JSON.stringify({
      ...dev,
      revoked: true,
      lastUsedAt: Date.now(),
    } satisfies BwDeviceRecord);
    const casOk = await kv.compareAndSwap(deviceKey, raw, nextJson, {
      expirationTtl: ttlSeconds,
    });
    if (casOk) {
      await Promise.all([
        deleteRefreshIndexIfPresent(kv, dev.refreshTokenHash),
        deleteRefreshIndexIfPresent(kv, dev.previousRefreshTokenHash),
      ]);
      return true;
    }
  }
  return false;
}

export async function revokeAllUserSessions(
  kv: KVStore,
  userId: string,
  options: { clearRemembered2fa?: boolean; ttlSeconds?: number } = {},
): Promise<number> {
  const ttlSeconds = options.ttlSeconds ?? 30 * 24 * 60 * 60;
  let revokedCount = 0;

  if (kv.list) {
    const listed = await kv.list({ prefix: `bw:device:${userId}:` });
    for (const entry of listed.keys) {
      const raw = await kv.get(entry.name);
      if (!raw) continue;
      try {
        const device = JSON.parse(raw) as BwDeviceRecord;
        await revokeDeviceRecord(kv, entry.name, device, ttlSeconds);
        if (!device.revoked) {
          revokedCount += 1;
        }
      } catch {
        await kv.delete(entry.name);
      }
    }
  }

  if (options.clearRemembered2fa) {
    await clearRememberedTwoFactor(kv, userId);
  }

  return revokedCount;
}

export function parseRefreshTokenIndex(raw: string): RefreshTokenIndexRecord | null {
  try {
    const parsed = JSON.parse(raw) as Partial<RefreshTokenIndexRecord>;
    if (
      typeof parsed.userId === 'string' &&
      parsed.userId &&
      typeof parsed.deviceIdentifier === 'string' &&
      parsed.deviceIdentifier &&
      typeof parsed.tokenFamilyId === 'string' &&
      parsed.tokenFamilyId
    ) {
      return {
        userId: parsed.userId,
        deviceIdentifier: parsed.deviceIdentifier,
        tokenFamilyId: parsed.tokenFamilyId,
        ...(parsed.state === 'active' || parsed.state === 'rotating'
          ? { state: parsed.state }
          : {}),
        ...(typeof parsed.rotateNonce === 'string'
          ? { rotateNonce: parsed.rotateNonce }
          : {}),
        ...(typeof parsed.leaseUntil === 'number'
          ? { leaseUntil: parsed.leaseUntil }
          : {}),
      };
    }
    return null;
  } catch {
    return null;
  }
}

export async function clearAllPortalAccessTokenCaches(
  kv: KVStore,
  email: string,
): Promise<void> {
  const normalized = email.trim().toLowerCase();
  const emailHash = (await sha256Hex(normalized)).slice(0, 16);
  const deletions: Promise<void>[] = [
    kv.delete(`bw:google:at:${normalized}`),
  ];
  if (kv.list) {
    const [sheetKeys, portalKeys] = await Promise.all([
      kv.list({ prefix: `bw:google:at:v2:${emailHash}:` }),
      kv.list({ prefix: `bw:google:portal-at:v2:${emailHash}:` }),
    ]);
    for (const k of sheetKeys.keys) {
      deletions.push(kv.delete(k.name));
    }
    for (const k of portalKeys.keys) {
      deletions.push(kv.delete(k.name));
    }
  }
  await Promise.all(deletions);
}
