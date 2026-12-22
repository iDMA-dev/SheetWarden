import type { BitwardenStorageAdapter } from '../storage/interface.js';
import type { KVStore } from '../types.js';
import { sha256Hex } from './crypto.js';

export function redactSensitiveText(input: string): string {
  return input
    .replace(/Bearer\s+[A-Za-z0-9\-_.~+/=]+/gi, 'Bearer [REDACTED]')
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, '[REDACTED_JWT]')
    .replace(/GOCSPX-[A-Za-z0-9_-]+/g, '[REDACTED_OAUTH_SECRET]')
    .replace(/ya29\.[A-Za-z0-9_-]+/g, '[REDACTED_GOOGLE_AT]')
    .replace(/1\/\/[A-Za-z0-9_-]+/g, '[REDACTED_GOOGLE_RT]')
    .replace(/v[12]\.gcm\.[A-Za-z0-9_.-]+/g, '[REDACTED_CIPHERTEXT]')
    .replace(/(client_secret|refresh_token|access_token|password|masterPasswordHash|totpSecret|recoveryCode)=([^&\s]+)/gi, '$1=[REDACTED]');
}

export async function pseudonymizeEmail(
  email: string,
  saltSeed = 'sheetwarden-audit',
): Promise<string> {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return 'usr:none';
  const digest = await sha256Hex(`${saltSeed}:${normalized}`);
  return `usr:${digest.slice(0, 12)}`;
}

export function sanitizeAuditCell(input: string, maxLen = 200): string {
  const cleaned = input.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, maxLen);
  if (/^[=+\-@]/.test(cleaned)) {
    return ` ${cleaned}`.slice(0, maxLen);
  }
  return cleaned;
}

export async function recordSecurityAudit(params: {
  kv: KVStore;
  storage?: BitwardenStorageAdapter | null;
  event: string;
  subjectEmailOrId?: string;
  deviceId: string;
  ipHash: string;
  status: 'SUCCESS' | 'FAILURE' | 'ALERT';
  detail?: string;
  saltSeed?: string;
}): Promise<void> {
  const timestamp = new Date().toISOString();
  const subjectHash = params.subjectEmailOrId
    ? await pseudonymizeEmail(params.subjectEmailOrId, params.saltSeed)
    : 'usr:anonymous';
  const safeDeviceId = sanitizeAuditCell(params.deviceId || 'unknown', 128);
  const safeDetail = params.detail
    ? sanitizeAuditCell(redactSensitiveText(params.detail), 200)
    : undefined;

  if (params.kv.appendAuditChain) {
    try {
      await params.kv.appendAuditChain({
        timestamp,
        event: params.event,
        subjectHash,
        deviceId: safeDeviceId,
        ipHash: params.ipHash,
        status: params.status,
        detail: safeDetail,
      });
    } catch (err) {
      console.error(
        '[sheetwarden audit_chain_error]',
        redactSensitiveText(err instanceof Error ? err.message : String(err)),
      );
    }
  }

  if (params.storage) {
    try {
      await params.storage.appendAuditLog({
        timestamp,
        event: params.event,
        deviceId: safeDeviceId,
        ipHash: params.ipHash,
        status: params.status,
        detail: safeDetail ? `${subjectHash} ${safeDetail}` : subjectHash,
      });
    } catch {
      // Sheet audit is best-effort and never trusted as tamper-proof
    }
  }
}
