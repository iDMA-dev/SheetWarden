export interface ParsedDomainInfo {
  protocol: string;
  hostname: string;
  registrableDomain: string;
  port: string;
  isSecure: boolean;
}

export type DomainMatchStrength = 'exact' | 'subdomain' | 'none';

const MULTI_LABEL_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.vn',
  'net.vn',
  'org.vn',
  'edu.vn',
  'gov.vn',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.sg',
  'com.br',
  'com.tw',
  'com.hk',
  'co.kr',
  'co.in',
]);

function isIpv4OrLocalhost(hostname: string): boolean {
  if (hostname === 'localhost') return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

export function extractRegistrableDomain(rawUrl: string): ParsedDomainInfo | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  let normalizedInput = trimmed;
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(normalizedInput)) {
    normalizedInput = `https://${normalizedInput}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    return null;
  }

  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!hostname) return null;

  // Reject userinfo in URLs like https://google.com@evil.com (parsed.hostname is evil.com,
  // which URL already resolves safely, and we also flag suspicious non-standard protocols)
  if (protocol !== 'https:' && protocol !== 'http:') {
    return null;
  }

  const isLocal = hostname === 'localhost' || hostname === '127.0.0.1';
  const isSecure = protocol === 'https:' || isLocal;

  let registrableDomain = hostname;
  if (!isIpv4OrLocalhost(hostname)) {
    const labels = hostname.split('.').filter(Boolean);
    if (labels.length >= 2) {
      const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
      if (MULTI_LABEL_SUFFIXES.has(lastTwo) && labels.length >= 3) {
        registrableDomain = `${labels[labels.length - 3]}.${lastTwo}`;
      } else {
        registrableDomain = lastTwo;
      }
    }
  }

  return {
    protocol,
    hostname,
    registrableDomain,
    port: parsed.port,
    isSecure,
  };
}

/**
 * Anti-phishing URL matching for Autofill.
 * - Blocks insecure HTTP pages (except localhost / 127.0.0.1).
 * - Requires exact registrable domain (eTLD+1) match.
 * - Never matches `google.com.evil.com` against `google.com`.
 */
export function matchUrlAgainstSaved(
  pageUrl: string,
  savedUrl: string,
): DomainMatchStrength {
  const page = extractRegistrableDomain(pageUrl);
  const saved = extractRegistrableDomain(savedUrl);
  if (!page || !saved) return 'none';
  if (!page.isSecure) return 'none';

  if (page.hostname === saved.hostname) {
    return 'exact';
  }
  if (page.registrableDomain === saved.registrableDomain) {
    return 'subdomain';
  }
  return 'none';
}

export function matchVaultUrls(
  pageUrl: string,
  savedUrls: string[] | undefined,
): DomainMatchStrength {
  if (!savedUrls || savedUrls.length === 0) return 'none';
  let best: DomainMatchStrength = 'none';
  for (const url of savedUrls) {
    const m = matchUrlAgainstSaved(pageUrl, url);
    if (m === 'exact') return 'exact';
    if (m === 'subdomain') best = 'subdomain';
  }
  return best;
}
