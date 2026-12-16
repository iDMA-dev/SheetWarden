🌐 **English** | [Tiếng Việt](../vi/CONNECT_BITWARDEN_CLIENTS.md) · [← Back to README](../../README.md)

# Connecting Your Google Sheet & Official Bitwarden Clients

Each user needs about **1 minute** to complete the two steps below so their entire password vault is encrypted locally and stored inside **their own personal Google Drive**:

---

## Step 1: Choose a Folder & Google Sheet on the Web Portal

1. Open your browser and visit your **Hugo Password Manager** server URL (for example: `https://sheetwarden.<subdomain>.workers.dev/`).
2. Click **"Sign in with Google Drive"** → select your Google account and grant the minimal `drive.file` permission.
3. Choose **one of three options** to set where your vault lives on Google Drive:
   - **Create New Folder & Sheet:** Pick an existing folder or type a new folder name (e.g., `SheetWarden_Vault`) and Sheet name → click **Create Folder & Initialize Sheet**.
   - **Pick Existing Sheet:** Choose from Sheets accessible to this app and click **Connect Selected Sheet**.
   - **Enter Spreadsheet ID:** Paste the URL or ID of a Google Sheet you created → click **Verify & Connect**.
4. Once status shows **"Connected"**, copy the **Server URL** and **Email** displayed on the portal.

> **Security Note:** All vault tabs inside your Sheet (`BW_Users`, `BW_Ciphers`, `BW_Folders`, `BW_AuditLogs`) contain encrypted ciphertexts (Bitwarden client-side Zero-Knowledge encryption + optional server-side `AES-256-GCM` wrapping), so even if someone opens or downloads the Sheet directly, they cannot read your passwords.

---

## Step 2: Create Account & Sign In via Official Bitwarden Clients

### A. Chrome / Edge / Brave / Firefox Browser Extension
1. Install the official **Bitwarden Password Manager** extension from the Chrome Web Store / Edge Add-ons / Firefox Add-ons.
2. On the login screen, click **`Logging in on: bitwarden.com`** → choose **Self-hosted**.
3. Paste your **Server URL** from Step 1 → click **Save**.
4. Click **Create account**, enter the **exact same Google email you connected in Step 1**, and choose a strong **Master Password**.
   - After logging in, go to **Settings → Security → Keys → KDF algorithm** and switch to **Argon2id** (recommended).

### B. Desktop App (macOS & Windows) & Mobile (iOS / Android)
1. Download **Bitwarden Desktop** (macOS / Windows) or **Bitwarden Mobile** (App Store / Google Play).
2. Choose **Self-hosted**, paste the same **Server URL**, and log in with your Email and Master Password.
3. Enable biometric unlock:
   - **macOS:** **Settings → Account security → Unlock with Touch ID**.
   - **Windows:** **Settings → Account security → Unlock with Windows Hello**.
   - **iOS / Android:** **Settings → Account security → Unlock with Face ID / Biometrics**.

---

## Step 3: Enable Two-Factor Authentication (2FA — Recommended)

Each user can enable account-level TOTP 2FA (compatible with Google Authenticator, Authy, 1Password, or Apple Passwords) by running:

```bash
npm run setup-2fa -w @hugo-pass/bitwarden-worker
```

Enter your Worker URL, Email, and Master Password → scan the `otpauth://` URI or Base32 secret into your Authenticator app → confirm with the 6-digit code and store your **Recovery Code** safely offline.

In addition, every account includes `premium: true` enabled by default, meaning you can also paste TOTP secrets for individual websites (Gmail, GitHub, banking, etc.) directly into each item's **Authenticator Key (TOTP)** field inside Bitwarden to auto-fill 6-digit login codes.
