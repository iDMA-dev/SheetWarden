🌐 **English** | [Tiếng Việt](./SECURITY.vi.md)

# Security Policy & Architecture

## Zero-Knowledge Guarantee

**Hugo Password Manager** is designed so that **neither the server operator nor Google can read user passwords**:

1. **Client-Side Encryption:** Official Bitwarden clients derive the user's symmetric encryption key from their Master Password locally using `PBKDF2-SHA256` or `Argon2id` and encrypt all vault items (`name`, `username`, `password`, `notes`, `uris`, `totp`, `fields`) before sending payloads to the Worker.
2. **Server Password Hashing:** The client-derived authentication hash is never stored verbatim; Hugo Password Manager stretches it server-side with `PBKDF2-SHA256` (100,000 iterations) and a per-user random salt using constant-time verification.
3. **Minimal Google Scope (`drive.file`) & Per-User BYO OAuth:** Hugo Password Manager only accesses spreadsheets created by the portal or explicitly selected by the user. OAuth refresh tokens are encrypted at rest with `AES-256-GCM` (`SERVER_ENC_KEY`) and bound via AAD (`hugo-bw:oauth-rt:v1:<email>`). When users supply their own Google Cloud OAuth Client ID & Secret via the Web Portal, their OAuth Client Secret is likewise encrypted at rest with `AES-256-GCM` bound via AAD (`hugo-bw:oauth-cs:v1:<email>`), and short-lived pre-auth OAuth states use AAD (`hugo-bw:oauth-state-cs:v1:<state>`). Server-wide `GOOGLE_OAUTH_CLIENT_SECRET` is optional when operating in Per-User BYO OAuth mode.
4. **2FA & Anti-Replay:**
   - Account TOTP secrets are encrypted at rest (`AES-256-GCM` with AAD `hugo-bw:totp:v1:<userId>`).
   - Used TOTP time-step counters are recorded in D1 (`bw:totp:used:<userId>:<counter>`) to prevent replay attacks within the same 30s window.
   - Login and 2FA verification endpoints enforce IP + email rate limiting (5 failed attempts per 15-minute window).
5. **Sheet Formula Injection Prevention:** All Google Sheets API v4 writes strictly use `valueInputOption=RAW`.
6. **5-Minute Registration Lock & Anti-Hijack Rules:**
   - Connecting a Google Sheet on the Web Portal opens a **5-minute (`300s`) registration window** bound to the user's network (`IPv4` or `IPv6 /64` prefix via `normalizeClientNetworkId`) for seamless registration from the same network without needing an extra code.
   - Registrations arriving from a different network require an **8-character one-time fallback code** shown on the Portal (pasted into Bitwarden's `Name` or `Master password hint` field). The code is encrypted at rest (`hugo-bw:regcode:v1:<email>`), verified via `SHA-256` + constant-time comparison, stripped before user persistence, single-use consumed, and rate-limited (5 failed attempts per 15-minute window).
7. **Password Hint Privacy:** Unauthenticated Bitwarden hint endpoints (`/api/accounts/password-hint`) never leak stored hints via public responses or unauthenticated email triggers. Authenticated users can view their saved hint inside the Google-authenticated Web Portal (`GET /portal/api/hint`).

## Secret Hygiene Rules for Contributors

- **Never commit** `.dev.vars`, `wrangler.local.toml`, `*.pem`, or Google Service Account JSON files.
- Always configure production secrets via `wrangler secret put` (or Cloudflare Dashboard encrypted secrets).
- Keep real Cloudflare `account_id` and D1 `database_id` values strictly inside gitignored `wrangler.local.toml`.

## Reporting a Vulnerability

If you discover a security issue, please report it privately to the maintainers via GitHub Security Advisories on `iDMA-dev/SheetWarden` instead of opening a public issue.

For deep cryptographic details, see [docs/en/SECURITY_SPEC.md](./docs/en/SECURITY_SPEC.md) and the full reviewer package in [docs/en/AI_AUDIT_BRIEF.md](./docs/en/AI_AUDIT_BRIEF.md).
