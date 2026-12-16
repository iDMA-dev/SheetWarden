🌐 **English** | [Tiếng Việt](../vi/CONNECT_BITWARDEN_CLIENTS.md) · [← Back to README](../../README.md)

# Connecting Your Google Sheet & Official Bitwarden Clients

Each user needs about **1 minute** to complete the two steps below so their entire password vault is encrypted locally and stored inside **their own personal Google Drive**:

---

## Step 1: Choose a Folder & Google Sheet on the Web Portal

1. Open your browser and visit your **Hugo Password Manager** server URL — for example the public instance **`https://pass.idma.dev/`** (Cloudflare `workers.dev` backup domain, independent of `idma.dev`: **`https://sheetwarden.gafaba.workers.dev/`**) or your own self-hosted Worker URL.
2. **Sign in using your own Google OAuth Client ID & Secret (recommended for public / privacy-first usage) or Server OAuth (if enabled):**
   - On the Web Portal, copy the **Authorized Redirect URI** displayed (`https://<server>/portal/auth/google/callback`, plus the **Backup Redirect URI** if listed, e.g. `https://sheetwarden.gafaba.workers.dev/portal/auth/google/callback`).
   - In your own [Google Cloud Console](https://console.cloud.google.com/), create/select a project, enable **Google Drive API** and **Google Sheets API**, configure OAuth Consent Screen (`External`, add your own Gmail to **Test users**), and create an **OAuth Client ID (Web application)** with those Redirect URIs.
   - Paste your **Google OAuth Client ID** and **Google OAuth Client Secret** into the Web Portal and click **"Connect with My Google OAuth"** → grant the minimal `drive.file` permission. *(If the operator enabled server-wide OAuth, you can alternatively click "Sign in with Google (Server OAuth)").*
3. Choose **one of three options** to set where your vault lives on Google Drive:
   - **Create New Folder & Sheet:** Pick an existing folder or type a new folder name (e.g., `SheetWarden_Vault`) and Sheet name → click **Create Folder & Initialize Sheet**.
   - **Pick Existing Sheet:** Choose from Sheets accessible to this app and click **Connect Selected Sheet**.
   - **Enter Spreadsheet ID:** Paste the URL or ID of a Google Sheet you created → click **Verify & Connect**.
4. Once status shows **"Connected"**, copy:
   - **Server URL** (and save the **Backup Server URL** such as `https://sheetwarden.gafaba.workers.dev` if shown — both point to the exact same D1 binding and your Google Sheet if the primary domain is ever unreachable),
   - **Email**, and
   - The **One-Time Registration Code** (`XXXX-XXXX`, valid for **15 minutes**) displayed below your Email — required during your first **Create account** step on Bitwarden so nobody else can register under your email while it's unclaimed.

> **Security Note:** All vault tabs inside your Sheet (`BW_Users`, `BW_Ciphers`, `BW_Folders`, `BW_AuditLogs`) contain encrypted ciphertexts (Bitwarden client-side Zero-Knowledge encryption + optional server-side `AES-256-GCM` wrapping), so even if someone opens or downloads the Sheet directly, they cannot read your passwords.

---

## Step 2: Create Account & Sign In via Official Open-Source Bitwarden Clients

### Official Open-Source Download Links

| Platform | Download Link |
| :--- | :--- |
| **All Platforms Overview** | [bitwarden.com/download](https://bitwarden.com/download/) |
| **Chrome / Edge / Brave Extension** | [Chrome Web Store](https://chromewebstore.google.com/detail/bitwarden-password-manage/nngceckbapebfimnlniiiahkandclblb) |
| **Firefox Add-on** | [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/) |
| **Desktop (Windows / macOS / Linux)** | [GitHub Releases (`bitwarden/clients`)](https://github.com/bitwarden/clients/releases) |
| **iOS App Store** | [Apple App Store](https://apps.apple.com/app/bitwarden-password-manager/id1137397744) |
| **Android (Google Play / F-Droid Open-Source)** | [Google Play](https://play.google.com/store/apps/details?id=com.x8bit.bitwarden) · [F-Droid](https://mobileapp.bitwarden.com/fdroid/) |
| **Open-Source GitHub Repository** | [github.com/bitwarden/clients](https://github.com/bitwarden/clients) |

### A. Chrome / Edge / Brave / Firefox Browser Extension
1. Install the official open-source **Bitwarden Password Manager** extension from the links above.
2. On the login screen, click **`Logging in on: bitwarden.com`** → choose **Self-hosted**.
3. Paste your **Server URL** from Step 1 → click **Save**.
4. Click **Create account**, enter the **exact same Google email you connected in Step 1**, choose a strong **Master Password**, and paste the **8-character Registration Code** from Step 1 into the **Master password hint** field.
   - The server verifies and burns that one-time code immediately and clears the hint field automatically. If 15 minutes pass before you finish, click **Generate New Code** on the Web Portal.
   - After logging in, go to **Settings → Security → Keys → KDF algorithm** and switch to **Argon2id** (recommended).

### B. Desktop App (macOS & Windows) & Mobile (iOS / Android)
1. Download **Bitwarden Desktop** (from [GitHub Releases](https://github.com/bitwarden/clients/releases) or [bitwarden.com/download](https://bitwarden.com/download/)) or **Bitwarden Mobile** (App Store / Google Play / F-Droid).
2. Choose **Self-hosted**, paste the same **Server URL**, and log in directly with your Email and Master Password *(extra devices do **not** need the Portal or Registration Code again)*.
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
