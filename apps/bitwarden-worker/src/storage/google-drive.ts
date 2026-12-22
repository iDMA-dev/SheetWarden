import { base64UrlToBytes, bytesToUtf8 } from '@hugo-pass/crypto-core';
import { redactSensitiveText } from '../security/audit.js';

const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URL = 'https://openidconnect.googleapis.com/v1/userinfo';
const GOOGLE_REVOKE_URL = 'https://oauth2.googleapis.com/revoke';
const GOOGLE_DRIVE_FILES_URL = 'https://www.googleapis.com/drive/v3/files';

export const DRIVE_FOLDER_MIME = 'application/vnd.google-apps.folder';
export const DRIVE_SHEET_MIME = 'application/vnd.google-apps.spreadsheet';

export interface DriveFileInfo {
  id: string;
  name: string;
  mimeType: string;
  parents?: string[];
  modifiedTime?: string;
  webViewLink?: string;
  trashed?: boolean;
  capabilities?: {
    canEdit?: boolean;
  };
}

const GOOGLE_FETCH_TIMEOUT_MS = 15_000;

function withTimeoutInit(init: RequestInit | undefined, timeoutMs = GOOGLE_FETCH_TIMEOUT_MS): RequestInit {
  if (init?.signal || typeof AbortSignal === 'undefined' || typeof AbortSignal.timeout !== 'function') {
    return init ?? {};
  }
  return {
    ...(init ?? {}),
    signal: AbortSignal.timeout(timeoutMs),
  };
}

export function buildGoogleAuthUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge?: string;
}): string {
  const query = new URLSearchParams({
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    response_type: 'code',
    scope: 'openid email https://www.googleapis.com/auth/drive.file',
    access_type: 'offline',
    prompt: 'consent',
    state: params.state,
  });
  if (params.codeChallenge) {
    query.set('code_challenge', params.codeChallenge);
    query.set('code_challenge_method', 'S256');
  }
  return `${GOOGLE_AUTH_URL}?${query.toString()}`;
}

function validateGoogleIdTokenClaims(
  idToken: string,
  expectedClientId: string,
  expectedEmail: string,
): string | undefined {
  const parts = idToken.split('.');
  if (parts.length !== 3 || !parts[1]) {
    throw new Error('Google OAuth returned malformed id_token');
  }
  const claims = JSON.parse(bytesToUtf8(base64UrlToBytes(parts[1]))) as {
    iss?: string;
    aud?: string;
    sub?: string;
    email?: string;
    email_verified?: boolean;
    exp?: number;
  };
  if (
    claims.iss !== 'https://accounts.google.com' &&
    claims.iss !== 'accounts.google.com'
  ) {
    throw new Error('Google id_token issuer mismatch');
  }
  if (claims.aud !== expectedClientId) {
    throw new Error('Google id_token audience mismatch');
  }
  if (claims.email_verified !== true) {
    throw new Error('Google account email is not verified');
  }
  if (claims.email && claims.email.trim().toLowerCase() !== expectedEmail) {
    throw new Error('Google id_token email mismatch');
  }
  if (typeof claims.exp === 'number' && claims.exp <= Math.floor(Date.now() / 1000)) {
    throw new Error('Google id_token is expired');
  }
  return claims.sub?.trim() || undefined;
}

export async function exchangeGoogleAuthCode(params: {
  code: string;
  redirectUri: string;
  clientId: string;
  clientSecret: string;
  codeVerifier?: string;
  fetchImpl?: typeof fetch;
}): Promise<{
  accessToken: string;
  refreshToken?: string;
  expiresIn: number;
  email: string;
  sub: string;
}> {
  const fetchFn = params.fetchImpl ?? fetch;
  const formBody = new URLSearchParams({
    code: params.code,
    client_id: params.clientId,
    client_secret: params.clientSecret,
    redirect_uri: params.redirectUri,
    grant_type: 'authorization_code',
  });
  if (params.codeVerifier) {
    formBody.set('code_verifier', params.codeVerifier);
  }

  const tokenResp = await fetchFn(
    GOOGLE_TOKEN_URL,
    withTimeoutInit({
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formBody.toString(),
    }),
  );

  if (!tokenResp.ok) {
    const errText = redactSensitiveText(await tokenResp.text());
    throw new Error(`Google OAuth token exchange failed (${tokenResp.status}): ${errText}`);
  }

  const tokenData = (await tokenResp.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    id_token?: string;
  };
  if (!tokenData.access_token) {
    throw new Error('Google OAuth token exchange did not return an access_token');
  }

  const userResp = await fetchFn(
    GOOGLE_USERINFO_URL,
    withTimeoutInit({
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    }),
  );
  if (!userResp.ok) {
    const errText = redactSensitiveText(await userResp.text());
    throw new Error(`Google userinfo failed (${userResp.status}): ${errText}`);
  }
  const userInfo = (await userResp.json()) as {
    sub?: string;
    email?: string;
    email_verified?: boolean;
  };
  const email = (userInfo.email ?? '').trim().toLowerCase();
  if (!email) {
    throw new Error('Google account did not return an email address');
  }
  if (userInfo.email_verified !== true) {
    throw new Error('Google account email is not verified');
  }

  const userInfoSub = userInfo.sub?.trim() || undefined;
  const idTokenSub = tokenData.id_token
    ? validateGoogleIdTokenClaims(tokenData.id_token, params.clientId, email)
    : undefined;
  if (userInfoSub && idTokenSub && userInfoSub !== idTokenSub) {
    throw new Error('Google id_token sub mismatch');
  }
  const sub = userInfoSub ?? idTokenSub;
  if (!sub) {
    throw new Error('Google account did not return a sub identifier');
  }

  return {
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token,
    expiresIn: tokenData.expires_in ?? 3600,
    email,
    sub,
  };
}

export async function refreshGoogleAccessToken(params: {
  refreshToken: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
}): Promise<{ accessToken: string; expiresIn: number }> {
  const fetchFn = params.fetchImpl ?? fetch;
  const resp = await fetchFn(
    GOOGLE_TOKEN_URL,
    withTimeoutInit({
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        refresh_token: params.refreshToken,
        client_id: params.clientId,
        client_secret: params.clientSecret,
        grant_type: 'refresh_token',
      }).toString(),
    }),
  );
  if (!resp.ok) {
    const errText = redactSensitiveText(await resp.text());
    throw new Error(`Google OAuth refresh failed (${resp.status}): ${errText}`);
  }
  const data = (await resp.json()) as { access_token: string; expires_in?: number };
  return {
    accessToken: data.access_token,
    expiresIn: data.expires_in ?? 3600,
  };
}

export async function revokeGoogleToken(
  token: string,
  fetchImpl?: typeof fetch,
): Promise<boolean> {
  const fetchFn = fetchImpl ?? fetch;
  try {
    const resp = await fetchFn(
      GOOGLE_REVOKE_URL,
      withTimeoutInit(
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ token }).toString(),
        },
        10_000,
      ),
    );
    return resp.ok;
  } catch {
    // Best-effort revocation; caller reports warning if unconfirmed
    return false;
  }
}

async function listDriveFilesByQuery(
  accessToken: string,
  q: string,
  fetchImpl?: typeof fetch,
): Promise<DriveFileInfo[]> {
  const fetchFn = fetchImpl ?? fetch;
  const query = new URLSearchParams({
    q,
    fields: 'files(id,name,mimeType,parents,modifiedTime,webViewLink)',
    orderBy: 'modifiedTime desc',
    pageSize: '100',
  });
  const resp = await fetchFn(
    `${GOOGLE_DRIVE_FILES_URL}?${query.toString()}`,
    withTimeoutInit({
      headers: { Authorization: `Bearer ${accessToken}` },
    }),
  );
  if (!resp.ok) {
    const text = redactSensitiveText(await resp.text());
    throw new Error(`Google Drive list failed (${resp.status}): ${text}`);
  }
  const data = (await resp.json()) as { files?: DriveFileInfo[] };
  return data.files ?? [];
}

export async function listDriveFolders(
  accessToken: string,
  fetchImpl?: typeof fetch,
): Promise<DriveFileInfo[]> {
  return listDriveFilesByQuery(
    accessToken,
    `mimeType='${DRIVE_FOLDER_MIME}' and trashed=false`,
    fetchImpl,
  );
}

export async function listDriveSpreadsheets(
  accessToken: string,
  fetchImpl?: typeof fetch,
): Promise<DriveFileInfo[]> {
  return listDriveFilesByQuery(
    accessToken,
    `mimeType='${DRIVE_SHEET_MIME}' and trashed=false`,
    fetchImpl,
  );
}

export async function createDriveFolder(
  accessToken: string,
  name: string,
  parentId?: string,
  fetchImpl?: typeof fetch,
): Promise<DriveFileInfo> {
  const fetchFn = fetchImpl ?? fetch;
  const resp = await fetchFn(
    `${GOOGLE_DRIVE_FILES_URL}?fields=id,name,mimeType,parents,webViewLink`,
    withTimeoutInit({
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name,
        mimeType: DRIVE_FOLDER_MIME,
        ...(parentId ? { parents: [parentId] } : {}),
      }),
    }),
  );
  if (!resp.ok) {
    const text = redactSensitiveText(await resp.text());
    throw new Error(`Google Drive create folder failed (${resp.status}): ${text}`);
  }
  return (await resp.json()) as DriveFileInfo;
}

export async function createDriveSpreadsheet(
  accessToken: string,
  name: string,
  folderId?: string,
  fetchImpl?: typeof fetch,
): Promise<DriveFileInfo> {
  const fetchFn = fetchImpl ?? fetch;
  const resp = await fetchFn(
    `${GOOGLE_DRIVE_FILES_URL}?fields=id,name,mimeType,parents,webViewLink`,
    withTimeoutInit({
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name,
        mimeType: DRIVE_SHEET_MIME,
        ...(folderId ? { parents: [folderId] } : {}),
      }),
    }),
  );
  if (!resp.ok) {
    const text = redactSensitiveText(await resp.text());
    throw new Error(`Google Drive create spreadsheet failed (${resp.status}): ${text}`);
  }
  return (await resp.json()) as DriveFileInfo;
}

export async function getDriveFileMetadata(
  accessToken: string,
  fileId: string,
  fetchImpl?: typeof fetch,
): Promise<DriveFileInfo> {
  const fetchFn = fetchImpl ?? fetch;
  const query = new URLSearchParams({
    fields: 'id,name,mimeType,parents,modifiedTime,webViewLink,trashed,capabilities(canEdit)',
  });
  const resp = await fetchFn(
    `${GOOGLE_DRIVE_FILES_URL}/${encodeURIComponent(fileId)}?${query.toString()}`,
    withTimeoutInit({
      headers: { Authorization: `Bearer ${accessToken}` },
    }),
  );
  if (!resp.ok) {
    const text = redactSensitiveText(await resp.text());
    throw new Error(`Google Drive metadata failed (${resp.status}): ${text}`);
  }
  return (await resp.json()) as DriveFileInfo;
}
