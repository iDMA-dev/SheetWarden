import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  generateTotpCode,
  randomBytes,
} from '@hugo-pass/crypto-core';
import {
  GoogleSheetsBitwardenAdapter,
  MemoryKVStore,
  createBitwardenApp,
  type BitwardenWorkerEnv,
} from '../src/index.js';

interface FakeDriveState {
  folders: Map<string, { id: string; name: string; parents?: string[] }>;
  sheets: Map<
    string,
    {
      id: string;
      name: string;
      parents?: string[];
      tabs: Map<string, { sheetId: number; rows: string[][] }>;
    }
  >;
  revokedTokens: string[];
  tokenRequests?: Array<{ grantType: string; clientId: string; clientSecret: string }>;
}

function createMockGoogleFetch(state: FakeDriveState): typeof fetch {
  let idSeq = 1;
  let sheetTabIdSeq = 10;

  return async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';
    const bodyStr = typeof init?.body === 'string' ? init.body : '';
    const authHeader =
      init?.headers instanceof Headers
        ? init.headers.get('Authorization')
        : (init?.headers as Record<string, string> | undefined)?.Authorization;

    // 1. OAuth Token Exchange & Refresh
    if (url === 'https://oauth2.googleapis.com/token') {
      const params = new URLSearchParams(bodyStr);
      const grantType = params.get('grant_type') ?? '';
      state.tokenRequests?.push({
        grantType,
        clientId: params.get('client_id') ?? '',
        clientSecret: params.get('client_secret') ?? '',
      });
      if (grantType === 'authorization_code') {
        const code = params.get('code') ?? '';
        // code encodes the mock user ("alice" or "bob")
        return new Response(
          JSON.stringify({
            access_token: `at_${code}`,
            refresh_token: `rt_${code}`,
            expires_in: 3600,
          }),
          { status: 200 },
        );
      }
      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token') ?? '';
        const who = rt.replace(/^rt_/, '');
        return new Response(
          JSON.stringify({
            access_token: `at_${who}`,
            expires_in: 3600,
          }),
          { status: 200 },
        );
      }
    }

    if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
      const who = (authHeader ?? '').replace('Bearer at_', '');
      return new Response(
        JSON.stringify({
          sub: `google-sub-${who}`,
          email: `${who}@gmail.com`,
          email_verified: true,
        }),
        { status: 200 },
      );
    }

    if (url === 'https://oauth2.googleapis.com/revoke') {
      const params = new URLSearchParams(bodyStr);
      state.revokedTokens.push(params.get('token') ?? '');
      return new Response('{}', { status: 200 });
    }

    // 2. Google Drive API v3
    if (url.startsWith('https://www.googleapis.com/drive/v3/files')) {
      const parsed = new URL(url);
      if (method === 'GET' && parsed.pathname === '/drive/v3/files') {
        const q = parsed.searchParams.get('q') ?? '';
        if (q.includes('folder')) {
          return new Response(
            JSON.stringify({
              files: Array.from(state.folders.values()).map((f) => ({
                id: f.id,
                name: f.name,
                mimeType: 'application/vnd.google-apps.folder',
              })),
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            files: Array.from(state.sheets.values()).map((s) => ({
              id: s.id,
              name: s.name,
              mimeType: 'application/vnd.google-apps.spreadsheet',
              parents: s.parents,
            })),
          }),
          { status: 200 },
        );
      }

      if (method === 'GET') {
        const fileId = decodeURIComponent(parsed.pathname.split('/').pop() ?? '');
        const folder = state.folders.get(fileId);
        if (folder) {
          return new Response(
            JSON.stringify({
              id: folder.id,
              name: folder.name,
              mimeType: 'application/vnd.google-apps.folder',
            }),
            { status: 200 },
          );
        }
        const sheet = state.sheets.get(fileId);
        if (sheet) {
          return new Response(
            JSON.stringify({
              id: sheet.id,
              name: sheet.name,
              mimeType: 'application/vnd.google-apps.spreadsheet',
              parents: sheet.parents,
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
      }

      if (method === 'POST') {
        const body = JSON.parse(bodyStr) as {
          name: string;
          mimeType: string;
          parents?: string[];
        };
        if (body.mimeType === 'application/vnd.google-apps.folder') {
          const id = `fld_${idSeq++}`;
          state.folders.set(id, { id, name: body.name, parents: body.parents });
          return new Response(
            JSON.stringify({ id, name: body.name, mimeType: body.mimeType }),
            { status: 200 },
          );
        }
        const id = `sht_${idSeq++}`;
        state.sheets.set(id, {
          id,
          name: body.name,
          parents: body.parents,
          tabs: new Map(),
        });
        return new Response(
          JSON.stringify({
            id,
            name: body.name,
            mimeType: body.mimeType,
            parents: body.parents,
          }),
          { status: 200 },
        );
      }
    }

    // 3. Google Sheets API v4
    if (url.startsWith('https://sheets.googleapis.com/v4/spreadsheets/')) {
      const parsed = new URL(url);
      const rest = parsed.pathname.replace('/v4/spreadsheets/', '');
      const [rawSheetIdEnc, ...subParts] = rest.split('/');
      const sheetId = decodeURIComponent(rawSheetIdEnc!.replace(/:batchUpdate$/, ''));
      const subPath = subParts.join('/');
      const sheet = state.sheets.get(sheetId);
      if (!sheet) {
        return new Response(JSON.stringify({ error: 'Spreadsheet not found' }), {
          status: 404,
        });
      }

      if (method === 'GET' && !subPath) {
        return new Response(
          JSON.stringify({
            sheets: Array.from(sheet.tabs.entries()).map(([title, t]) => ({
              properties: { sheetId: t.sheetId, title },
            })),
          }),
          { status: 200 },
        );
      }

      if (method === 'POST' && rawSheetIdEnc!.endsWith(':batchUpdate')) {
        const targetSheet = sheet;
        const body = JSON.parse(bodyStr) as {
          requests: Array<{
            addSheet?: { properties: { title: string } };
            deleteDimension?: {
              range: { sheetId: number; startIndex: number; endIndex: number };
            };
          }>;
        };
        for (const r of body.requests) {
          if (r.addSheet) {
            targetSheet.tabs.set(r.addSheet.properties.title, {
              sheetId: sheetTabIdSeq++,
              rows: [],
            });
          }
          if (r.deleteDimension) {
            const tab = Array.from(targetSheet.tabs.values()).find(
              (t) => t.sheetId === r.deleteDimension!.range.sheetId,
            );
            if (tab) {
              tab.rows.splice(
                r.deleteDimension.range.startIndex,
                r.deleteDimension.range.endIndex - r.deleteDimension.range.startIndex,
              );
            }
          }
        }
        return new Response('{}', { status: 200 });
      }

      if (url.includes('/values:batchUpdate')) {
        const body = JSON.parse(bodyStr) as {
          data: Array<{ range: string; values: string[][] }>;
        };
        for (const entry of body.data) {
          const [tabName, cellRange] = entry.range.split('!');
          const tab = sheet.tabs.get(tabName!) ?? {
            sheetId: sheetTabIdSeq++,
            rows: [],
          };
          sheet.tabs.set(tabName!, tab);
          const m = cellRange?.match(/([A-Z]+)(\d+)/);
          const colLetter = m?.[1] ?? 'A';
          const rowIdx = m ? Number(m[2]) - 1 : 0;
          const colIdx = colLetter.charCodeAt(0) - 'A'.charCodeAt(0);
          while (tab.rows.length <= rowIdx) tab.rows.push([]);
          for (let offset = 0; offset < entry.values[0]!.length; offset++) {
            while (tab.rows[rowIdx]!.length <= colIdx + offset) tab.rows[rowIdx]!.push('');
            tab.rows[rowIdx]![colIdx + offset] = entry.values[0]![offset]!;
          }
        }
        return new Response('{}', { status: 200 });
      }

      if (subPath.startsWith('values/')) {
        const rangeEnc = subPath.replace(/^values\//, '').replace(/:append$/, '');
        const range = decodeURIComponent(rangeEnc);
        const [tabName, cellRange] = range.split('!');
        const tab = sheet.tabs.get(tabName!) ?? {
          sheetId: sheetTabIdSeq++,
          rows: [],
        };
        sheet.tabs.set(tabName!, tab);

        if (method === 'GET') {
          const startRow = cellRange?.includes('A2') ? 1 : 0;
          const endRow = cellRange?.endsWith('1') ? 1 : tab.rows.length;
          return new Response(
            JSON.stringify({ values: tab.rows.slice(startRow, endRow) }),
            { status: 200 },
          );
        }

        if (method === 'PUT') {
          const body = JSON.parse(bodyStr) as { values: string[][] };
          const rowMatch = cellRange?.match(/A(\d+)/);
          const startIdx = rowMatch ? Number(rowMatch[1]) - 1 : 0;
          body.values.forEach((rowVals, i) => {
            tab.rows[startIdx + i] = rowVals;
          });
          return new Response('{}', { status: 200 });
        }

        if (method === 'POST' && subPath.endsWith(':append')) {
          const body = JSON.parse(bodyStr) as { values: string[][] };
          tab.rows.push(...body.values);
          return new Response('{}', { status: 200 });
        }
      }
    }

    return new Response(JSON.stringify({ error: `Unhandled mock URL: ${url}` }), {
      status: 500,
    });
  };
}

function extractCookieValue(headers: Headers, name: string): string {
  const list =
    typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : (headers.get('Set-Cookie') ?? '').split(/,(?=\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/);
  for (const header of list) {
    const match = header.match(new RegExp(`(?:^|\\s)${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}=([^;]+)`));
    if (match?.[1]) {
      return `${name}=${match[1]}`;
    }
  }
  return '';
}

interface PortalAuthCtx {
  cookie: string;
  csrfToken: string;
}

async function fetchPortalCsrf(
  reqFn: (path: string, init?: RequestInit) => Promise<Response>,
  cookie: string,
): Promise<string> {
  const res = await reqFn('/portal/api/me', { headers: { Cookie: cookie } });
  const json = (await res.json()) as { csrfToken?: string };
  return json.csrfToken ?? '';
}

describe('BYO Google Sheets Multi-User Portal & Isolation', () => {
  it('lets each user connect their own Google Drive folder/sheet and isolates Bitwarden vaults strictly', async () => {
    const driveState: FakeDriveState = {
      folders: new Map([['fld_existing', { id: 'fld_existing', name: 'ExistingFolder' }]]),
      sheets: new Map([
        [
          'sht_bob_existing',
          {
            id: 'sht_bob_existing',
            name: 'Bob_Existing_Sheet',
            parents: ['fld_existing'],
            tabs: new Map(),
          },
        ],
      ]),
      revokedTokens: [],
    };

    const kv = new MemoryKVStore();
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'multi-user-jwt-secret-at-least-32-chars',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'byo-google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_OAUTH_CLIENT_ID: 'mock-client-id',
      GOOGLE_OAUTH_CLIENT_SECRET: 'mock-client-secret',
    };

    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: createMockGoogleFetch(driveState),
    });

    const req = (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (!headers.has('CF-Connecting-IP')) {
        headers.set('CF-Connecting-IP', '203.0.113.88');
      }
      return app.request(`https://bw.hugo.test${path}`, { ...init, headers }, env);
    };

    // 0. Root "/" serves the English-default bilingual Web Portal HTML (EN + VI) with externalized assets
    const home = await req('/');
    expect(home.status).toBe(200);
    const homeHtml = await home.text();
    expect(homeHtml).toContain('<html lang="en">');
    expect(homeHtml).toContain('class="lang-btn active" id="langEnBtn"');
    expect(homeHtml).toContain('Hugo Password Manager — BYO Google Sheet Vault');
    expect(homeHtml).toContain('id="langViBtn"');
    expect(homeHtml).toContain('id="langEnBtn"');
    expect(homeHtml).toContain('/portal/assets/portal.css');
    expect(homeHtml).toContain('/portal/assets/portal.js');
    expect(homeHtml).toContain('Sign in with Your Own Google OAuth');
    expect(homeHtml).toContain('id="regCodeText"');
    expect(homeHtml).toContain('id="regenRegCodeBtn"');
    expect(homeHtml).toContain('https://bitwarden.com/download/');
    expect(homeHtml).toContain('https://github.com/bitwarden/clients/releases');
    expect(homeHtml).toContain('https://github.com/bitwarden/clients');

    const jsRes = await req('/portal/assets/portal.js');
    expect(jsRes.status).toBe(200);
    const jsText = await jsRes.text();
    expect(jsText).toContain('hugo_portal_lang');
    expect(jsText).toContain('Đăng nhập bằng Google OAuth của riêng bạn');

    // Unconnected user cannot register yet
    const unconnectedReg = await req(
      '/identity/accounts/register/send-verification-email',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'charlie@gmail.com' }),
      },
    );
    expect(unconnectedReg.status).toBe(400);
    const unconnectedErr = (await unconnectedReg.json()) as { message: string };
    expect(unconnectedErr.message).toContain('connect your Google Sheet first');

    // Helper: OAuth login on Web Portal for a given user ("alice" or "bob")
    async function portalLogin(who: string): Promise<PortalAuthCtx> {
      const start = await req('/portal/auth/google');
      expect(start.status).toBe(302);
      const loc = new URL(start.headers.get('Location')!);
      const state = loc.searchParams.get('state')!;
      expect(state).toBeTruthy();
      const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
      expect(bindCookie).toBeTruthy();

      const cb = await req(
        `/portal/auth/google/callback?code=${encodeURIComponent(who)}&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: bindCookie } },
      );
      expect(cb.status).toBe(302);
      const cookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
      expect(cookie).toBeTruthy();
      const csrfToken = await fetchPortalCsrf(req, cookie);
      expect(csrfToken).toBeTruthy();
      return { cookie, csrfToken };
    }

    // 1. Alice logs in via Google OAuth & creates her own Folder + Sheet
    const { cookie: aliceCookie, csrfToken: aliceCsrf } = await portalLogin('alice');
    const aliceCreate = await req('/portal/api/drive/create-vault', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://bw.hugo.test',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
      body: JSON.stringify({
        folderName: 'Alice_Vault_Folder',
        sheetName: 'Alice_Passwords',
      }),
    });
    expect(aliceCreate.status).toBe(200);
    const aliceBind = (await aliceCreate.json()) as {
      binding: { spreadsheetId: string; folderName: string };
      registration: { registered: boolean; code: string | null; expiresAt: number | null };
    };
    expect(aliceBind.binding.folderName).toBe('Alice_Vault_Folder');
    expect(aliceBind.registration.registered).toBe(false);
    expect(aliceBind.registration.code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(typeof aliceBind.registration.expiresAt).toBe('number');

    // Verify /portal/api/me never leaks encryptedRefreshToken and exposes active registration code
    const aliceMe = await req('/portal/api/me', { headers: { Cookie: aliceCookie } });
    const aliceMeJson = await aliceMe.text();
    expect(aliceMeJson).not.toContain('encryptedRefreshToken');
    expect(aliceMeJson).not.toContain('rt_alice');
    const aliceMeParsed = JSON.parse(aliceMeJson) as {
      registration: { registered: boolean; code: string | null };
    };
    expect(aliceMeParsed.registration.registered).toBe(false);
    expect(aliceMeParsed.registration.code).toBe(aliceBind.registration.code);

    // 2. Bob logs in via Google OAuth & selects his existing Sheet inside ExistingFolder
    const { cookie: bobCookie, csrfToken: bobCsrf } = await portalLogin('bob');
    const bobSelect = await req('/portal/api/drive/select-sheet', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://bw.hugo.test',
        'X-Portal-CSRF': bobCsrf,
        Cookie: bobCookie,
      },
      body: JSON.stringify({ spreadsheetId: 'sht_bob_existing' }),
    });
    expect(bobSelect.status).toBe(200);
    const bobBind = (await bobSelect.json()) as {
      binding: { spreadsheetId: string; folderName: string };
      registration: { registered: boolean; code: string | null; expiresAt: number | null };
    };
    expect(bobBind.binding.spreadsheetId).toBe('sht_bob_existing');
    expect(bobBind.binding.folderName).toBe('ExistingFolder');
    expect(bobBind.registration.registered).toBe(false);
    expect(bobBind.registration.code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    // 3. Enforce Portal one-time registration code for Alice before allowing registration
    const aliceHash = bytesToBase64(randomBytes(32));
    const aliceVerifyRes = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com' }),
    });
    expect(aliceVerifyRes.status).toBe(200);
    const aliceVerifyToken = (await aliceVerifyRes.json()) as string;

    // Reject missing code from a different network/IP
    const aliceNoCode = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.77',
      },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: aliceHash,
        userSymmetricKey: '2.alice@gmail.com_key',
        emailVerificationToken: aliceVerifyToken,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(aliceNoCode.status).toBe(400);

    // Reject wrong code from a different network/IP
    const aliceWrongCode = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.77',
      },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: aliceHash,
        userSymmetricKey: '2.alice@gmail.com_key',
        emailVerificationToken: aliceVerifyToken,
        masterPasswordHint: 'AAAA-0000',
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(aliceWrongCode.status).toBe(400);

    // Regenerate registration code invalidates previous code and issues a new working one
    const regenRes = await req('/portal/api/registration-code', {
      method: 'POST',
      headers: {
        Origin: 'https://bw.hugo.test',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
    });
    expect(regenRes.status).toBe(200);
    const regenJson = (await regenRes.json()) as {
      registration: { code: string };
    };
    const aliceNewCode = regenJson.registration.code;
    expect(aliceNewCode).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    if (aliceNewCode !== aliceBind.registration.code) {
      const aliceOldCodeRes = await req('/identity/accounts/register/finish', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.77',
        },
        body: JSON.stringify({
          email: 'alice@gmail.com',
          masterPasswordHash: aliceHash,
          userSymmetricKey: '2.alice@gmail.com_key',
          emailVerificationToken: aliceVerifyToken,
          masterPasswordHint: aliceBind.registration.code,
          kdf: 0,
          kdfIterations: 600000,
        }),
      });
      expect(aliceOldCodeRes.status).toBe(400);
    }

    // Helper: register & login a Bitwarden account for a connected user with Portal code
    async function bwRegisterAndLogin(
      email: string,
      passwordHash: string,
      regCode: string,
    ) {
      const vRes = await req('/identity/accounts/register/send-verification-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });
      expect(vRes.status).toBe(200);
      const token = (await vRes.json()) as string;

      const rRes = await req('/identity/accounts/register/finish', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          masterPasswordHash: passwordHash,
          userSymmetricKey: `2.${email}_key`,
          emailVerificationToken: token,
          masterPasswordHint: regCode,
          kdf: 0,
          kdfIterations: 600000,
        }),
      });
      expect(rRes.status).toBe(200);

      const loginRes = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: email,
          password: passwordHash,
          deviceIdentifier: `dev_${email}`,
          deviceName: `Browser ${email}`,
        }).toString(),
      });
      expect(loginRes.status).toBe(200);
      return (await loginRes.json()) as { access_token: string };
    }

    const bobHash = bytesToBase64(randomBytes(32));
    const aliceBw = await bwRegisterAndLogin('alice@gmail.com', aliceHash, aliceNewCode);
    const bobBw = await bwRegisterAndLogin(
      'bob@gmail.com',
      bobHash,
      bobBind.registration.code!,
    );

    // After registration: /portal/api/me shows registered=true, code burned, and regen returns 409
    const aliceMeAfter = (await (
      await req('/portal/api/me', { headers: { Cookie: aliceCookie } })
    ).json()) as { registration: { registered: boolean; code: string | null; expiresAt: number | null } };
    expect(aliceMeAfter.registration).toEqual({
      registered: true,
      code: null,
      expiresAt: null,
    });
    const aliceRegenAfter = await req('/portal/api/registration-code', {
      method: 'POST',
      headers: {
        Origin: 'https://bw.hugo.test',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
    });
    expect(aliceRegenAfter.status).toBe(409);

    const aliceSheetCheck = driveState.sheets.get(aliceBind.binding.spreadsheetId)!;
    expect(JSON.stringify(aliceSheetCheck.tabs.get('BW_Users')!.rows)).not.toContain(
      aliceNewCode,
    );

    // 4. Alice creates a folder & cipher in HER Sheet; Bob creates a cipher in HIS Sheet
    const aliceFolderRes = await req('/api/folders', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${aliceBw.access_token}`,
      },
      body: JSON.stringify({ name: '2.alice_folder' }),
    });
    const aliceFolder = (await aliceFolderRes.json()) as { id: string };

    const aliceCipherRes = await req('/api/ciphers', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${aliceBw.access_token}`,
      },
      body: JSON.stringify({
        type: 1,
        folderId: aliceFolder.id,
        name: '2.alice_bank',
        login: { password: '2.alice_secret_pw' },
      }),
    });
    const aliceCipher = (await aliceCipherRes.json()) as { id: string };

    await req('/api/ciphers', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bobBw.access_token}`,
      },
      body: JSON.stringify({
        type: 1,
        name: '2.bob_github',
        login: { password: '2.bob_secret_pw' },
      }),
    });

    // Verify Alice's Google Sheet ONLY has Alice's cipher; Bob's Sheet ONLY has Bob's cipher!
    const aliceSheet = driveState.sheets.get(aliceBind.binding.spreadsheetId)!;
    const bobSheet = driveState.sheets.get('sht_bob_existing')!;
    expect(aliceSheet.tabs.get('BW_Ciphers')!.rows).toHaveLength(2); // header + 1 cipher
    expect(bobSheet.tabs.get('BW_Ciphers')!.rows).toHaveLength(2); // header + 1 cipher
    expect(JSON.stringify(aliceSheet.tabs.get('BW_Ciphers')!.rows)).not.toContain(
      '2.alice_secret_pw',
    );

    // 5. Cross-user isolation: Bob CANNOT see, read, edit, or delete Alice's cipher/folder
    const bobSync = (await (
      await req('/api/sync', {
        headers: { Authorization: `Bearer ${bobBw.access_token}` },
      })
    ).json()) as { ciphers: Array<{ id: string }>; folders: unknown[] };
    expect(bobSync.ciphers).toHaveLength(1);
    expect(bobSync.ciphers[0]!.id).not.toBe(aliceCipher.id);
    expect(bobSync.folders).toHaveLength(0);

    const bobReadAlice = await req(`/api/ciphers/${aliceCipher.id}`, {
      headers: { Authorization: `Bearer ${bobBw.access_token}` },
    });
    expect(bobReadAlice.status).toBe(404);

    const bobDelAlice = await req(`/api/ciphers/${aliceCipher.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${bobBw.access_token}` },
    });
    expect(bobDelAlice.status).toBe(404);

    // 6. Alice enables 2FA; Bob continues logging in without 2FA
    const t0 = Date.now();
    const realNow = Date.now;
    Date.now = () => t0;
    try {
      const get2fa = await req('/api/two-factor/get-authenticator', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${aliceBw.access_token}`,
        },
        body: JSON.stringify({ masterPasswordHash: aliceHash }),
      });
      const { key: aliceTotp } = (await get2fa.json()) as { key: string };
      await req('/api/two-factor/authenticator', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${aliceBw.access_token}`,
        },
        body: JSON.stringify({
          masterPasswordHash: aliceHash,
          key: aliceTotp,
          token: generateTotpCode(aliceTotp, { timestampMs: t0 }).code,
        }),
      });

      const bobLoginAgain = await req('/identity/connect/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: 'bob@gmail.com',
          password: bobHash,
          deviceIdentifier: 'dev_bob2',
        }).toString(),
      });
      expect(bobLoginAgain.status).toBe(200);
    } finally {
      Date.now = realNow;
    }

    // 7. Alice disconnects her Google Sheet -> her binding & token removed, Bob unaffected
    const disc = await req('/portal/api/disconnect', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://bw.hugo.test',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
      body: JSON.stringify({ confirm: true }),
    });
    expect(disc.status).toBe(200);
    expect(driveState.revokedTokens).toContain('rt_alice');

    const aliceSyncAfterDisc = await req('/api/sync', {
      headers: { Authorization: `Bearer ${aliceBw.access_token}` },
    });
    expect(aliceSyncAfterDisc.status).toBe(401);

    const bobSyncAfterAliceDisc = await req('/api/sync', {
      headers: { Authorization: `Bearer ${bobBw.access_token}` },
    });
    expect(bobSyncAfterAliceDisc.status).toBe(200);
  });

  it('supports per-user BYO Google OAuth Client ID & Secret with zero server OAuth config', async () => {
    const tokenRequests: Array<{
      grantType: string;
      clientId: string;
      clientSecret: string;
    }> = [];
    const driveState: FakeDriveState = {
      folders: new Map(),
      sheets: new Map(),
      revokedTokens: [],
      tokenRequests,
    };

    const kv = new MemoryKVStore();
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'byo-oauth-jwt-secret-at-least-32-chars',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'byo-google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      BACKUP_SERVER_URL: 'https://pass2.idma.dev',
    };

    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: createMockGoogleFetch(driveState),
    });

    const req = (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (!headers.has('CF-Connecting-IP')) {
        headers.set('CF-Connecting-IP', '203.0.113.99');
      }
      return app.request(`https://pass.idma.dev${path}`, { ...init, headers }, env);
    };

    // 1. Unauthenticated /portal/api/me shows serverOAuthEnabled=false and backupServerUrl
    const guestMe = (await (await req('/portal/api/me')).json()) as {
      authenticated: boolean;
      serverOAuthEnabled: boolean;
      backupServerUrl: string | null;
    };
    expect(guestMe).toEqual({
      authenticated: false,
      serverOAuthEnabled: false,
      backupServerUrl: 'https://pass2.idma.dev',
    });

    // Reject invalid BYO OAuth input
    const badStart = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
      },
      body: JSON.stringify({ clientId: 'short', clientSecret: '123' }),
    });
    expect(badStart.status).toBe(400);

    // 2. Alice submits her own Google OAuth Client ID & Secret
    const startRes = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
      },
      body: JSON.stringify({
        clientId: 'alice-own.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-alice-own-secret',
      }),
    });
    expect(startRes.status).toBe(200);
    const { authUrl } = (await startRes.json()) as { authUrl: string };
    const parsedAuth = new URL(authUrl);
    expect(parsedAuth.searchParams.get('client_id')).toBe('alice-own.apps.googleusercontent.com');
    expect(parsedAuth.searchParams.get('redirect_uri')).toBe(
      'https://pass.idma.dev/portal/auth/google/callback',
    );
    const state = parsedAuth.searchParams.get('state')!;
    const bindCookie = extractCookieValue(startRes.headers, '__Host-hugo_oauth_bind');

    // 3. Follow callback -> creates Portal session cookie
    const cbRes = await req(
      `/portal/auth/google/callback?code=alice&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: bindCookie } },
    );
    expect(cbRes.status).toBe(302);
    const cookie = extractCookieValue(cbRes.headers, '__Host-hugo_portal_sid');
    expect(cookie).toBeTruthy();
    const csrfToken = await fetchPortalCsrf(req, cookie);

    // 4. Alice creates her vault Sheet using her own OAuth client
    const createVaultRes = await req('/portal/api/drive/create-vault', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({
        folderName: 'Alice_Own_OAuth',
        sheetName: 'Alice_Sheet',
      }),
    });
    expect(createVaultRes.status).toBe(200);

    // 5. Verify /portal/api/me reports oauthMode="byo" and NEVER leaks OAuth secret
    const meRes = await req('/portal/api/me', { headers: { Cookie: cookie } });
    const meText = await meRes.text();
    const meJson = JSON.parse(meText) as {
      authenticated: boolean;
      oauthMode: string;
      oauthClientIdPreview: string;
      backupServerUrl: string;
      registration: { registered: boolean; code: string | null };
    };
    expect(meJson.authenticated).toBe(true);
    expect(meJson.oauthMode).toBe('byo');
    expect(meJson.oauthClientIdPreview).toBe('alice-own.apps.g...');
    expect(meJson.backupServerUrl).toBe('https://pass2.idma.dev');
    expect(meJson.registration.registered).toBe(false);
    expect(meJson.registration.code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(meText).not.toContain('GOCSPX-alice-own-secret');
    expect(meText).not.toContain('encryptedOAuthClientSecret');

    // 6. Register + login Bitwarden user + create cipher + sync using Alice's own OAuth client
    const aliceHash = bytesToBase64(randomBytes(32));
    const vRes = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com' }),
    });
    expect(vRes.status).toBe(200);
    const emailToken = (await vRes.json()) as string;
    const finishRes = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        masterPasswordHash: aliceHash,
        userSymmetricKey: '2.alice_key',
        emailVerificationToken: emailToken,
        masterPasswordHint: meJson.registration.code,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(finishRes.status).toBe(200);
    const tokRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: aliceHash,
        deviceIdentifier: 'dev_byo_alice',
      }).toString(),
    });
    const { access_token } = (await tokRes.json()) as { access_token: string };

    const addCipher = await req('/api/ciphers', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({
        type: 1,
        name: '2.my_site',
        login: { password: '2.my_secret_pw' },
      }),
    });
    expect(addCipher.status).toBe(200);

    const syncRes = await req('/api/sync', {
      headers: { Authorization: `Bearer ${access_token}` },
    });
    expect(syncRes.status).toBe(200);
    const syncData = (await syncRes.json()) as { ciphers: Array<{ id: string }> };
    expect(syncData.ciphers).toHaveLength(1);

    // Verify BOTH authorization_code and refresh_token used Alice's own OAuth credentials
    const codeReq = tokenRequests.find((t) => t.grantType === 'authorization_code');
    const refreshReqs = tokenRequests.filter((t) => t.grantType === 'refresh_token');
    expect(codeReq).toEqual({
      grantType: 'authorization_code',
      clientId: 'alice-own.apps.googleusercontent.com',
      clientSecret: 'GOCSPX-alice-own-secret',
    });
    expect(refreshReqs.length).toBeGreaterThanOrEqual(1);
    for (const r of refreshReqs) {
      expect(r.clientId).toBe('alice-own.apps.googleusercontent.com');
      expect(r.clientSecret).toBe('GOCSPX-alice-own-secret');
    }

    // 7. Disconnect removes binding & wipes encrypted client secret / refresh token
    const disc = await req('/portal/api/disconnect', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ confirm: true }),
    });
    expect(disc.status).toBe(200);
    expect(await kv.get('bw:binding:email:alice@gmail.com')).toBeNull();
  });

  it('formats Google Sheets/Drive SERVICE_DISABLED and OAuth invalid_grant as structured Portal JSON errors', async () => {
    const setupPortalSession = async (googleFetchImpl: typeof fetch) => {
      const kv = new MemoryKVStore();
      const env: BitwardenWorkerEnv = {
        BW_KV: kv,
        JWT_SECRET: 'err-fmt-jwt-secret-at-least-32-chars!!',
        SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
        STORAGE_MODE: 'byo-google-sheets',
        ENCRYPT_SHEET_AT_REST: 'true',
      };
      const app = createBitwardenApp({
        kvFactory: () => kv,
        googleFetchImpl,
      });
      const req = (path: string, init: RequestInit = {}) =>
        app.request(`https://pass.idma.dev${path}`, init, env);

      const startRes = await req('/portal/auth/google/start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://pass.idma.dev',
        },
        body: JSON.stringify({
          clientId: 'err-test.apps.googleusercontent.com',
          clientSecret: 'GOCSPX-err-test-secret',
        }),
      });
      const { authUrl } = (await startRes.json()) as { authUrl: string };
      const state = new URL(authUrl).searchParams.get('state')!;
      const bindCookie = extractCookieValue(startRes.headers, '__Host-hugo_oauth_bind');
      const cbRes = await req(
        `/portal/auth/google/callback?code=alice&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: bindCookie } },
      );
      const cookie = extractCookieValue(cbRes.headers, '__Host-hugo_portal_sid');
      const csrfToken = await fetchPortalCsrf(req, cookie);
      return { req, cookie, csrfToken };
    };

    // Case 1: Google Sheets API disabled during POST /portal/api/drive/create-vault
    {
      const baseFetch = createMockGoogleFetch({
        folders: new Map(),
        sheets: new Map(),
        revokedTokens: [],
      });
      const sheetsDisabledFetch: typeof fetch = async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.startsWith('https://sheets.googleapis.com/')) {
          return new Response(
            JSON.stringify({
              error: {
                code: 403,
                message:
                  'Google Sheets API has not been used in project 984066222109 before or it is disabled.',
                status: 'PERMISSION_DENIED',
                details: [
                  {
                    reason: 'SERVICE_DISABLED',
                    metadata: { service: 'sheets.googleapis.com' },
                  },
                ],
              },
            }),
            { status: 403 },
          );
        }
        return baseFetch(input, init);
      };
      const { req, cookie, csrfToken } = await setupPortalSession(sheetsDisabledFetch);
      const res = await req('/portal/api/drive/create-vault', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://pass.idma.dev',
          'X-Portal-CSRF': csrfToken,
          Cookie: cookie,
        },
        body: JSON.stringify({ folderName: 'VaultFolder', sheetName: 'VaultSheet' }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error?: string };
      expect(body.error).toContain('Google Sheets API is not enabled');
    }

    // Case 2: Google Drive API disabled during GET /portal/api/drive/folders
    {
      const baseFetch = createMockGoogleFetch({
        folders: new Map(),
        sheets: new Map(),
        revokedTokens: [],
      });
      const driveDisabledFetch: typeof fetch = async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.startsWith('https://www.googleapis.com/drive/v3/files')) {
          return new Response(
            JSON.stringify({
              error: {
                code: 403,
                message:
                  'Google Drive API has not been used in project 984066222109 before or it is disabled.',
                status: 'PERMISSION_DENIED',
                details: [
                  {
                    reason: 'SERVICE_DISABLED',
                    metadata: { service: 'drive.googleapis.com' },
                  },
                ],
              },
            }),
            { status: 403 },
          );
        }
        return baseFetch(input, init);
      };
      const { req, cookie } = await setupPortalSession(driveDisabledFetch);
      const res = await req('/portal/api/drive/folders', {
        headers: { Cookie: cookie },
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error?: string };
      expect(body.error).toContain('Google Drive API is not enabled');
    }

    // Case 3: OAuth refresh returns 400 invalid_grant during GET /portal/api/drive/folders
    {
      const baseFetch = createMockGoogleFetch({
        folders: new Map(),
        sheets: new Map(),
        revokedTokens: [],
      });
      const revokedFetch: typeof fetch = async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const bodyStr = typeof init?.body === 'string' ? init.body : '';
        if (
          url === 'https://oauth2.googleapis.com/token' &&
          new URLSearchParams(bodyStr).get('grant_type') === 'refresh_token'
        ) {
          return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
        }
        return baseFetch(input, init);
      };
      const { req, cookie } = await setupPortalSession(revokedFetch);
      const res = await req('/portal/api/drive/folders', {
        headers: { Cookie: cookie },
      });
      expect(res.status).toBe(401);
      const body = (await res.json()) as { error?: string };
      expect(body.error).toContain('expired or was revoked');
    }
  });

  it('does not trigger Illegal invocation when fetch enforces global receiver binding', async () => {
    const baseFetch = createMockGoogleFetch({
      folders: new Map(),
      sheets: new Map(),
      revokedTokens: [],
    });
    function strictFetch(
      this: unknown,
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> {
      if (this !== undefined && this !== globalThis) {
        return Promise.reject(new TypeError('Illegal invocation'));
      }
      return baseFetch(input, init);
    }

    const kv = new MemoryKVStore();
    const serverEncKey = bytesToBase64(randomBytes(32));
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'strict-fetch-jwt-secret-at-least-32-ch',
      SERVER_ENC_KEY: serverEncKey,
      STORAGE_MODE: 'byo-google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
    };
    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: strictFetch as typeof fetch,
    });
    const req = (path: string, init: RequestInit = {}) =>
      app.request(`https://pass.idma.dev${path}`, init, env);

    const startRes = await req('/portal/auth/google/start', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
      },
      body: JSON.stringify({
        clientId: 'strict-test.apps.googleusercontent.com',
        clientSecret: 'GOCSPX-strict-test-secret',
      }),
    });
    const { authUrl } = (await startRes.json()) as { authUrl: string };
    const state = new URL(authUrl).searchParams.get('state')!;
    const bindCookie = extractCookieValue(startRes.headers, '__Host-hugo_oauth_bind');
    const cbRes = await req(
      `/portal/auth/google/callback?code=alice&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: bindCookie } },
    );
    const cookie = extractCookieValue(cbRes.headers, '__Host-hugo_portal_sid');
    const csrfToken = await fetchPortalCsrf(req, cookie);

    const createRes = await req('/portal/api/drive/create-vault', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': csrfToken,
        Cookie: cookie,
      },
      body: JSON.stringify({ folderName: 'SheetWarden_Vault', sheetName: 'SheetWarden_Vault' }),
    });
    expect(createRes.status).toBe(200);
    const createJson = (await createRes.json()) as {
      ok?: boolean;
      binding?: { spreadsheetId?: string };
    };
    expect(createJson.ok).toBe(true);
    expect(createJson.binding?.spreadsheetId).toBeTruthy();

    // Direct adapter ensureSchema() with strictFetch receiver guard
    const adapter = new GoogleSheetsBitwardenAdapter({
      authMode: 'oauth-refresh',
      oauthClientId: 'strict-test.apps.googleusercontent.com',
      oauthClientSecret: 'GOCSPX-strict-test-secret',
      refreshToken: 'rt_alice',
      userEmail: 'alice@gmail.com',
      spreadsheetId: createJson.binding!.spreadsheetId!,
      kv,
      serverEncKey,
      fetchImpl: strictFetch as typeof fetch,
    });
    await expect(adapter.ensureSchema()).resolves.toBeUndefined();
  });

  it('supports registration code in Name field, Google-protected GET /portal/api/hint, and safe password-hint endpoints', async () => {
    const driveState: MockDriveState = {
      folders: new Map(),
      sheets: new Map(),
      revokedTokens: [],
    };
    const kv = new MemoryKVStore();
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'hint-test-jwt-secret-at-least-32-chars',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'byo-google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      GOOGLE_OAUTH_CLIENT_ID: 'mock-client-id',
      GOOGLE_OAUTH_CLIENT_SECRET: 'mock-client-secret',
    };
    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: createMockGoogleFetch(driveState),
    });
    const req = (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (!headers.has('CF-Connecting-IP')) {
        headers.set('CF-Connecting-IP', '203.0.113.99');
      }
      return app.request(`https://pass.idma.dev${path}`, { ...init, headers }, env);
    };

    async function portalLogin(who: string): Promise<PortalAuthCtx> {
      const start = await req('/portal/auth/google');
      const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
      const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
      const cb = await req(
        `/portal/auth/google/callback?code=${encodeURIComponent(who)}&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: bindCookie } },
      );
      const cookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
      const csrfToken = await fetchPortalCsrf(req, cookie);
      return { cookie, csrfToken };
    }

    // 1. Alice connects Drive and receives a 1-time registration code
    const { cookie: aliceCookie, csrfToken: aliceCsrf } = await portalLogin('alice');
    const createRes = await req('/portal/api/drive/create-vault', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
      body: JSON.stringify({ folderName: 'Alice_Hint_Vault', sheetName: 'Alice_Hint_Sheet' }),
    });
    expect(createRes.status).toBe(200);
    const { registration } = (await createRes.json()) as {
      registration: { code: string };
    };

    // Unauthenticated /portal/api/hint returns 401
    const unauthHintRes = await req('/portal/api/hint');
    expect(unauthHintRes.status).toBe(401);

    // Before Bitwarden registration, Alice sees registered=false, hint=null
    const preHintRes = await req('/portal/api/hint', { headers: { Cookie: aliceCookie } });
    expect(preHintRes.status).toBe(200);
    expect(await preHintRes.json()).toEqual({ registered: false, hint: null });

    // 2. Register Alice from a different network/IP with Portal code in `name` and personal hint in `masterPasswordHint`
    const sendVerify = await req('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.88',
      },
      body: JSON.stringify({ email: 'alice@gmail.com' }),
    });
    const emailVerificationToken = (await sendVerify.json()) as string;
    const aliceHash = bytesToBase64(randomBytes(32));

    const finishRes = await req('/identity/accounts/register/finish', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.88',
      },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        name: registration.code,
        masterPasswordHash: aliceHash,
        masterPasswordHint: 'My memorable hint 42',
        userSymmetricKey: '2.alice_sym_key',
        emailVerificationToken,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(finishRes.status).toBe(200);

    // 3. Log in and check profile: code cleared from `name`, personal hint preserved
    const loginRes = await req('/identity/connect/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: aliceHash,
        deviceIdentifier: 'dev-alice-hint',
        deviceName: 'Desktop',
      }).toString(),
    });
    expect(loginRes.status).toBe(200);
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const profileRes = await req('/api/accounts/profile', {
      headers: { Authorization: `Bearer ${access_token}` },
    });
    expect(profileRes.status).toBe(200);
    const profile = (await profileRes.json()) as {
      name: string | null;
      masterPasswordHint: string | null;
    };
    expect(profile.name).toBeNull();
    expect(profile.masterPasswordHint).toBe('My memorable hint 42');

    // 4. Google-authenticated Alice fetches her hint via GET /portal/api/hint
    const hintRes = await req('/portal/api/hint', { headers: { Cookie: aliceCookie } });
    expect(hintRes.status).toBe(200);
    expect(hintRes.headers.get('Cache-Control')).toBe('no-store');
    expect(await hintRes.json()).toEqual({
      registered: true,
      hint: 'My memorable hint 42',
    });

    // 5. Bob (different Google account with his own Sheet) cannot see Alice's hint
    const { cookie: bobCookie, csrfToken: bobCsrf } = await portalLogin('bob');
    await req('/portal/api/drive/create-vault', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': bobCsrf,
        Cookie: bobCookie,
      },
      body: JSON.stringify({ folderName: 'Bob_Vault', sheetName: 'Bob_Sheet' }),
    });
    const bobHintRes = await req('/portal/api/hint', { headers: { Cookie: bobCookie } });
    expect(bobHintRes.status).toBe(200);
    expect(await bobHintRes.json()).toEqual({ registered: false, hint: null });

    // 6. Public Bitwarden password-hint endpoints never leak Alice's hint
    for (const path of ['/api/accounts/password-hint', '/identity/accounts/password-hint']) {
      const publicHintRes = await req(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@gmail.com' }),
      });
      expect(publicHintRes.status).toBe(400);
      const bodyText = await publicHintRes.text();
      expect(bodyText).not.toContain('My memorable hint 42');
      expect(bodyText).toContain('Sign in with Google');
    }
  });

  it('allows frictionless same-IP registration within 5-minute window without code, while blocking different-IP attackers and expired windows', async () => {
    const driveState: MockDriveState = {
      folders: new Map(),
      sheets: new Map(),
      revokedTokens: [],
    };
    const kv = new MemoryKVStore();
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'same-ip-jwt-secret-at-least-32-chars!!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'byo-google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      ALLOW_SAME_IP_REGISTRATION: 'true',
      GOOGLE_OAUTH_CLIENT_ID: 'mock-client-id',
      GOOGLE_OAUTH_CLIENT_SECRET: 'mock-client-secret',
    };
    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: createMockGoogleFetch(driveState),
    });
    const req = (path: string, ip: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      headers.set('CF-Connecting-IP', ip);
      return app.request(`https://pass.idma.dev${path}`, { ...init, headers }, env);
    };

    async function portalLogin(who: string, ip: string): Promise<PortalAuthCtx> {
      const start = await req('/portal/auth/google', ip);
      const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
      const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
      const cb = await req(
        `/portal/auth/google/callback?code=${encodeURIComponent(who)}&state=${encodeURIComponent(state)}`,
        ip,
        { headers: { Cookie: bindCookie } },
      );
      const cookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
      const meRes = await req('/portal/api/me', ip, { headers: { Cookie: cookie } });
      const meJson = (await meRes.json()) as { csrfToken?: string };
      return { cookie, csrfToken: meJson.csrfToken ?? '' };
    }

    // 1. Alice connects her Sheet from IP 203.0.113.55
    const aliceIp = '203.0.113.55';
    const { cookie: aliceCookie, csrfToken: aliceCsrf } = await portalLogin('alice', aliceIp);
    const aliceCreate = await req('/portal/api/drive/create-vault', aliceIp, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
      body: JSON.stringify({ folderName: 'Alice_Vault', sheetName: 'Alice_Sheet' }),
    });
    expect(aliceCreate.status).toBe(200);

    // 2. Remote attacker from IP 198.51.100.99 without code is rejected (400)
    const attackerVerify = await req('/identity/accounts/register/send-verification-email', '198.51.100.99', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com' }),
    });
    expect(attackerVerify.status).toBe(200);
    const attackerToken = (await attackerVerify.json()) as string;

    const attackerFinish = await req('/identity/accounts/register/finish', '198.51.100.99', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        name: 'Attacker',
        masterPasswordHash: bytesToBase64(randomBytes(32)),
        masterPasswordHint: 'fake hint',
        userSymmetricKey: '2.attacker_key',
        emailVerificationToken: attackerToken,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(attackerFinish.status).toBe(400);
    expect(await attackerFinish.text()).toContain('8-character code');

    // 3. Alice registers from the SAME IP 203.0.113.55 with her real Name & Hint (no code needed!)
    const aliceVerify = await req('/identity/accounts/register/send-verification-email', aliceIp, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com' }),
    });
    expect(aliceVerify.status).toBe(200);
    const aliceToken = (await aliceVerify.json()) as string;
    const aliceHash = bytesToBase64(randomBytes(32));

    const aliceFinish = await req('/identity/accounts/register/finish', aliceIp, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        name: 'Hugo',
        masterPasswordHash: aliceHash,
        masterPasswordHint: 'My dog name',
        userSymmetricKey: '2.alice_sameip_key',
        emailVerificationToken: aliceToken,
        kdf: 0,
        kdfIterations: 600000,
      }),
    });
    expect(aliceFinish.status).toBe(200);

    // Registration window is deleted immediately after signup
    expect(await kv.get('bw:regcode:alice@gmail.com')).toBeNull();

    // Real Name & personal Hint are preserved, and GET /portal/api/hint returns 'My dog name'
    const loginRes = await req('/identity/connect/token', aliceIp, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: aliceHash,
        deviceIdentifier: 'dev-same-ip',
        deviceName: 'Desktop',
      }).toString(),
    });
    expect(loginRes.status).toBe(200);
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const profile = (await (
      await req('/api/accounts/profile', aliceIp, {
        headers: { Authorization: `Bearer ${access_token}` },
      })
    ).json()) as { name: string | null; masterPasswordHint: string | null };
    expect(profile.name).toBe('Hugo');
    expect(profile.masterPasswordHint).toBe('My dog name');

    const hintRes = await req('/portal/api/hint', aliceIp, {
      headers: { Cookie: aliceCookie },
    });
    expect(hintRes.status).toBe(200);
    expect(await hintRes.json()).toEqual({ registered: true, hint: 'My dog name' });

    // 4. Bob connects his Sheet from IP 203.0.113.66, then 5 min + 1 sec elapses -> expired window rejects even same IP
    const bobIp = '203.0.113.66';
    const baseTime = Date.now();
    const realNow = Date.now;
    Date.now = () => baseTime;
    try {
      const { cookie: bobCookie, csrfToken: bobCsrf } = await portalLogin('bob', bobIp);
      const bobCreate = await req('/portal/api/drive/create-vault', bobIp, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://pass.idma.dev',
          'X-Portal-CSRF': bobCsrf,
          Cookie: bobCookie,
        },
        body: JSON.stringify({ folderName: 'Bob_Vault', sheetName: 'Bob_Sheet' }),
      });
      expect(bobCreate.status).toBe(200);

      Date.now = () => baseTime + 5 * 60 * 1000 + 1000;
      const expiredVerify = await req('/identity/accounts/register/send-verification-email', bobIp, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'bob@gmail.com' }),
      });
      expect(expiredVerify.status).toBe(400);
      expect(await expiredVerify.text()).toContain('locked or expired');
    } finally {
      Date.now = realNow;
    }
  });

  it('supports Bitwarden 2026 RegisterDataCur + accountKeys, IPv6 /64 same-network matching, and Step 1 name JWT fallback', async () => {
    const driveState: FakeDriveState = {
      folders: new Map(),
      sheets: new Map(),
      revokedTokens: [],
    };
    const kv = new MemoryKVStore();
    const env: BitwardenWorkerEnv = {
      BW_KV: kv,
      JWT_SECRET: 'bw-2026-v2-jwt-secret-at-least-32-chars!!',
      SERVER_ENC_KEY: bytesToBase64(randomBytes(32)),
      STORAGE_MODE: 'byo-google-sheets',
      ENCRYPT_SHEET_AT_REST: 'true',
      ALLOW_SAME_IP_REGISTRATION: 'true',
      GOOGLE_OAUTH_CLIENT_ID: 'mock-client-id',
      GOOGLE_OAUTH_CLIENT_SECRET: 'mock-client-secret',
    };
    const app = createBitwardenApp({
      kvFactory: () => kv,
      googleFetchImpl: createMockGoogleFetch(driveState),
    });
    const req = (path: string, ip: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      headers.set('CF-Connecting-IP', ip);
      return app.request(`https://pass.idma.dev${path}`, { ...init, headers }, env);
    };

    async function portalLogin(who: string, ip: string): Promise<PortalAuthCtx> {
      const start = await req('/portal/auth/google', ip);
      const state = new URL(start.headers.get('Location')!).searchParams.get('state')!;
      const bindCookie = extractCookieValue(start.headers, '__Host-hugo_oauth_bind');
      const cb = await req(
        `/portal/auth/google/callback?code=${encodeURIComponent(who)}&state=${encodeURIComponent(state)}`,
        ip,
        { headers: { Cookie: bindCookie } },
      );
      const cookie = extractCookieValue(cb.headers, '__Host-hugo_portal_sid');
      const meRes = await req('/portal/api/me', ip, { headers: { Cookie: cookie } });
      const meJson = (await meRes.json()) as { csrfToken?: string };
      return { cookie, csrfToken: meJson.csrfToken ?? '' };
    }

    // Check updated /api/config metadata
    const cfgRes = await req('/api/config', '2402:800:61c4:12ab:1111:2222:3333:4444');
    expect(cfgRes.status).toBe(200);
    const cfgJson = (await cfgRes.json()) as {
      version: string;
      server: { name: string } | null;
      settings: { disableUserRegistration: boolean };
    };
    expect(cfgJson.version).toBe('2026.6.0');
    expect(cfgJson.server?.name).toBe('SheetWarden');
    expect(cfgJson.settings.disableUserRegistration).toBe(false);

    // 1. Alice connects Sheet from macOS browser IPv6 address (same /64 prefix)
    const aliceMacIpv6 = '2402:800:61c4:12ab:1111:2222:3333:4444';
    const { cookie: aliceCookie, csrfToken: aliceCsrf } = await portalLogin('alice', aliceMacIpv6);
    const aliceCreate = await req('/portal/api/drive/create-vault', aliceMacIpv6, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': aliceCsrf,
        Cookie: aliceCookie,
      },
      body: JSON.stringify({ folderName: 'Alice_2026', sheetName: 'Alice_2026_Sheet' }),
    });
    expect(aliceCreate.status).toBe(200);

    // 2. Windows Bitwarden Desktop on SAME home Wi-Fi (/64) has a different RFC 4941 IPv6 privacy suffix
    const aliceWinIpv6 = '2402:800:61c4:12ab:aaaa:bbbb:cccc:dddd';
    const sendVerify1 = await req('/identity/accounts/register/send-verification-email', aliceWinIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@gmail.com', name: 'Hugo' }),
    });
    expect(sendVerify1.status).toBe(200);
    const verifyToken1 = (await sendVerify1.json()) as string;
    const aliceAuthHash = bytesToBase64(randomBytes(32));

    // Bitwarden Desktop 2026 register/finish payload: NO top-level masterPasswordHash, userSymmetricKey, or name
    const finishRes1 = await req('/identity/accounts/register/finish', aliceWinIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@gmail.com',
        emailVerificationToken: verifyToken1,
        masterPasswordHint: 'KB@7**1',
        masterPasswordAuthentication: {
          kdf: { kdfType: 0, iterations: 600000, memory: null, parallelism: null },
          salt: 'alice@gmail.com',
          masterPasswordAuthenticationHash: aliceAuthHash,
        },
        masterPasswordUnlock: {
          kdf: { kdfType: 0, iterations: 600000, memory: null, parallelism: null },
          salt: 'alice@gmail.com',
          masterKeyWrappedUserKey: '2.alice_wrapped_user_key',
          containedKeyId: 'key-id-alice-v2',
        },
        accountKeys: {
          publicKeyEncryptionKeyPair: {
            wrappedPrivateKey: '2.alice_wrapped_priv_key',
            publicKey: 'alice_pub_key_b64',
            signedPublicKey: '2.alice_signed_pub_key',
          },
          signatureKeyPair: {
            signatureAlgorithm: 'ed25519',
            wrappedSigningKey: '2.alice_wrapped_sig_key',
            verifyingKey: 'alice_verifying_key_b64',
          },
          securityState: {
            securityState: 'alice_sec_state_b64',
            securityVersion: 2,
          },
        },
      }),
    });
    expect(finishRes1.status).toBe(200);
    expect(await finishRes1.json()).toEqual({
      object: 'registerFinish',
      captchaBypassToken: null,
    });

    // 2b. Prelogin & prelogin/password return kdfSettings + salt: null for Bitwarden 2026 clients
    for (const preloginPath of ['/identity/accounts/prelogin/password', '/identity/accounts/prelogin']) {
      const preRes = await req(preloginPath, aliceWinIpv6, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@gmail.com' }),
      });
      expect(preRes.status).toBe(200);
      expect(await preRes.json()).toEqual({
        kdf: 0,
        kdfIterations: 600000,
        kdfMemory: null,
        kdfParallelism: null,
        kdfSettings: {
          kdfType: 0,
          iterations: 600000,
          memory: null,
          parallelism: null,
        },
        salt: null,
      });
    }

    // 3. Password login returns UserDecryptionOptions + AccountKeys
    const loginRes = await req('/identity/connect/token', aliceWinIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'alice@gmail.com',
        password: aliceAuthHash,
        deviceIdentifier: 'dev-win-2026',
        deviceName: 'Windows Desktop',
      }).toString(),
    });
    expect(loginRes.status).toBe(200);
    const loginJson = (await loginRes.json()) as {
      access_token: string;
      refresh_token: string;
      UserDecryptionOptions: {
        hasMasterPassword: boolean;
        userKeyId?: string;
        masterPasswordUnlock: {
          masterKeyWrappedUserKey: string;
          masterKeyEncryptedUserKey: string;
          containedKeyId?: string;
          salt: string;
          kdf: { kdfType: number; iterations: number };
        };
      };
      AccountKeys: {
        publicKeyEncryptionKeyPair: {
          wrappedPrivateKey: string;
          publicKey: string;
          signedPublicKey: string;
        };
        signatureKeyPair: {
          wrappedSigningKey: string;
          verifyingKey: string;
        };
        securityState: { securityState: string; securityVersion: number };
      };
    };
    expect(loginJson.UserDecryptionOptions.hasMasterPassword).toBe(true);
    expect(loginJson.UserDecryptionOptions.userKeyId).toBe('key-id-alice-v2');
    expect(loginJson.UserDecryptionOptions.masterPasswordUnlock.masterKeyWrappedUserKey).toBe(
      '2.alice_wrapped_user_key',
    );
    expect(loginJson.UserDecryptionOptions.masterPasswordUnlock.containedKeyId).toBe(
      'key-id-alice-v2',
    );
    expect(loginJson.AccountKeys.publicKeyEncryptionKeyPair.signedPublicKey).toBe(
      '2.alice_signed_pub_key',
    );
    expect(loginJson.AccountKeys.signatureKeyPair.verifyingKey).toBe(
      'alice_verifying_key_b64',
    );
    expect(loginJson.AccountKeys.securityState).toEqual({
      securityState: 'alice_sec_state_b64',
      securityVersion: 2,
    });

    // 4. Refresh token also returns UserDecryptionOptions & AccountKeys
    const refreshRes = await req('/identity/connect/token', aliceWinIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: loginJson.refresh_token,
      }).toString(),
    });
    expect(refreshRes.status).toBe(200);
    const refreshJson = (await refreshRes.json()) as typeof loginJson;
    expect(refreshJson.UserDecryptionOptions.masterPasswordUnlock.masterKeyWrappedUserKey).toBe(
      '2.alice_wrapped_user_key',
    );
    expect(refreshJson.AccountKeys.signatureKeyPair.verifyingKey).toBe(
      'alice_verifying_key_b64',
    );

    // 5. Create cipher with per-cipher `key`, then /api/sync preserves cipher.key, profile.name, accountKeys, and userDecryption
    const createCipherRes = await req('/api/ciphers', aliceWinIpv6, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginJson.access_token}`,
      },
      body: JSON.stringify({
        type: 1,
        name: '2.cipher_name_enc',
        key: '2.cipher_key_enc',
        login: { username: '2.user_enc', password: '2.pass_enc' },
      }),
    });
    expect(createCipherRes.status).toBe(200);
    const createdCipher = (await createCipherRes.json()) as { key: string | null };
    expect(createdCipher.key).toBe('2.cipher_key_enc');

    const syncRes = await req('/api/sync', aliceWinIpv6, {
      headers: { Authorization: `Bearer ${loginJson.access_token}` },
    });
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as {
      profile: {
        name: string | null;
        masterPasswordHint: string | null;
        accountKeys: { publicKeyEncryptionKeyPair: { publicKey: string } };
      };
      ciphers: Array<{ key: string | null }>;
      userDecryption: { masterPasswordUnlock: { masterKeyWrappedUserKey: string } };
    };
    expect(syncJson.ciphers[0]?.key).toBe('2.cipher_key_enc');
    expect(syncJson.profile.name).toBe('Hugo');
    expect(syncJson.profile.masterPasswordHint).toBe('KB@7**1');
    expect(syncJson.profile.accountKeys.publicKeyEncryptionKeyPair.publicKey).toBe(
      'alice_pub_key_b64',
    );
    expect(syncJson.userDecryption.masterPasswordUnlock.masterKeyWrappedUserKey).toBe(
      '2.alice_wrapped_user_key',
    );

    // 6. Different IPv6 /64 network using 8-char Portal code in Step 1 Name (omitted in Step 2)
    const bobHostIpv6 = '2402:800:61c4:12ab::1';
    const bobRemoteIpv6 = '2402:800:9999:ffff::2';
    const { cookie: bobCookie, csrfToken: bobCsrf } = await portalLogin('bob', bobHostIpv6);
    const bobCreate = await req('/portal/api/drive/create-vault', bobHostIpv6, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://pass.idma.dev',
        'X-Portal-CSRF': bobCsrf,
        Cookie: bobCookie,
      },
      body: JSON.stringify({ folderName: 'Bob_2026', sheetName: 'Bob_2026_Sheet' }),
    });
    expect(bobCreate.status).toBe(200);
    const bobCreateJson = (await bobCreate.json()) as {
      registration: { code: string };
    };

    const bobVerify = await req('/identity/accounts/register/send-verification-email', bobRemoteIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@gmail.com', name: bobCreateJson.registration.code }),
    });
    expect(bobVerify.status).toBe(200);
    const bobVerifyToken = (await bobVerify.json()) as string;
    const bobHash = bytesToBase64(randomBytes(32));

    const bobFinish = await req('/identity/accounts/register/finish', bobRemoteIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'bob@gmail.com',
        emailVerificationToken: bobVerifyToken,
        masterPasswordHint: 'My personal hint',
        masterPasswordAuthentication: {
          kdf: { kdfType: 0, iterations: 600000 },
          salt: 'bob@gmail.com',
          masterPasswordAuthenticationHash: bobHash,
        },
        masterPasswordUnlock: {
          kdf: { kdfType: 0, iterations: 600000 },
          salt: 'bob@gmail.com',
          masterKeyWrappedUserKey: '2.bob_wrapped_key',
        },
        accountKeys: {
          userKeyEncryptedAccountPrivateKey: '2.bob_priv_key',
          accountPublicKey: 'bob_pub_key',
        },
      }),
    });
    expect(bobFinish.status).toBe(200);

    const bobLogin = await req('/identity/connect/token', bobRemoteIpv6, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: 'bob@gmail.com',
        password: bobHash,
        deviceIdentifier: 'dev-bob-remote',
        deviceName: 'Windows',
      }).toString(),
    });
    expect(bobLogin.status).toBe(200);
    const { access_token: bobToken } = (await bobLogin.json()) as { access_token: string };
    const bobProfile = (await (
      await req('/api/accounts/profile', bobRemoteIpv6, {
        headers: { Authorization: `Bearer ${bobToken}` },
      })
    ).json()) as { name: string | null; masterPasswordHint: string | null };
    expect(bobProfile.name).toBeNull();
    expect(bobProfile.masterPasswordHint).toBe('My personal hint');
  });
});
