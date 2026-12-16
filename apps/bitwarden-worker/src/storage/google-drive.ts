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
}

export function buildGoogleAuthUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
}): string {
  const query = new URLSearchParams({
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    response_type: 'code',
    scope: 'openid email https://www.googleapis.com/auth/drive.file',
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: 'true',
    state: params.state,
  });
  return `${GOOGLE_AUTH_URL}?${query.toString()}`;
}

export async function exchangeGoogleAuthCode(params: {
  code: string;
  redirectUri: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
}): Promise<{
  accessToken: string;
  refreshToken?: string;
  expiresIn: number;
  email: string;
}> {
  const fetchFn = params.fetchImpl ?? fetch;
  const tokenResp = await fetchFn(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code: params.code,
      client_id: params.clientId,
      client_secret: params.clientSecret,
      redirect_uri: params.redirectUri,
      grant_type: 'authorization_code',
    }).toString(),
  });

  if (!tokenResp.ok) {
    const errText = await tokenResp.text();
    throw new Error(`Google OAuth token exchange failed (${tokenResp.status}): ${errText}`);
  }

  const tokenData = (await tokenResp.json()) as {
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
  };

  const userResp = await fetchFn(GOOGLE_USERINFO_URL, {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
  });
  if (!userResp.ok) {
    const errText = await userResp.text();
    throw new Error(`Google userinfo failed (${userResp.status}): ${errText}`);
  }
  const userInfo = (await userResp.json()) as { email?: string; email_verified?: boolean };
  const email = (userInfo.email ?? '').trim().toLowerCase();
  if (!email) {
    throw new Error('Google account did not return an email address');
  }

  return {
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token,
    expiresIn: tokenData.expires_in ?? 3600,
    email,
  };
}

export async function refreshGoogleAccessToken(params: {
  refreshToken: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
}): Promise<{ accessToken: string; expiresIn: number }> {
  const fetchFn = params.fetchImpl ?? fetch;
  const resp = await fetchFn(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      refresh_token: params.refreshToken,
      client_id: params.clientId,
      client_secret: params.clientSecret,
      grant_type: 'refresh_token',
    }).toString(),
  });
  if (!resp.ok) {
    const errText = await resp.text();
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
): Promise<void> {
  const fetchFn = fetchImpl ?? fetch;
  try {
    await fetchFn(GOOGLE_REVOKE_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token }).toString(),
    });
  } catch {
    // Best-effort revocation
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
  const resp = await fetchFn(`${GOOGLE_DRIVE_FILES_URL}?${query.toString()}`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!resp.ok) {
    const text = await resp.text();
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
    {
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
    },
  );
  if (!resp.ok) {
    const text = await resp.text();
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
    {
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
    },
  );
  if (!resp.ok) {
    const text = await resp.text();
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
    fields: 'id,name,mimeType,parents,modifiedTime,webViewLink',
  });
  const resp = await fetchFn(
    `${GOOGLE_DRIVE_FILES_URL}/${encodeURIComponent(fileId)}?${query.toString()}`,
    {
      headers: { Authorization: `Bearer ${accessToken}` },
    },
  );
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`Google Drive metadata failed (${resp.status}): ${text}`);
  }
  return (await resp.json()) as DriveFileInfo;
}
