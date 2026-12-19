export function renderPortalHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Hugo Password Manager — BYO Google Sheet Vault (Bitwarden-Compatible)</title>
  <link rel="stylesheet" href="/portal/assets/portal.css" />
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="brand">
        <div class="logo">H</div>
        <div>
          <h1>Hugo Password Manager — BYO Google Sheet Vault</h1>
          <p class="subtitle" data-i18n-rich="subtitleHtml">
            Open-Source Zero-Knowledge Vault • Stored in your own Google Drive •
            <a href="https://github.com/iDMA-dev/SheetWarden" target="_blank" rel="noopener noreferrer" class="link-accent">GitHub Source ↗</a>
          </p>
        </div>
      </div>
      <div class="header-right">
        <div class="lang-switch" role="group" aria-label="Language">
          <button type="button" class="lang-btn active" id="langEnBtn" data-lang="en">EN</button>
          <button type="button" class="lang-btn" id="langViBtn" data-lang="vi">VI</button>
        </div>
        <div id="headerActions" class="row hidden header-actions">
          <span id="oauthModeBadge" class="badge ok hidden"></span>
          <span id="userBadge" class="badge"></span>
          <button class="btn btn-secondary" id="logoutBtn" data-i18n="logoutBtn">Sign Out Portal</button>
        </div>
      </div>
    </div>

    <div id="toast" class="toast"></div>

    <!-- Guest view (not signed in with Google) -->
    <div id="guestView" class="card">
      <h2 data-i18n="guestHeading">🔐 Connect Your Google Drive with Your Own OAuth App</h2>
      <p class="muted-lead" data-i18n-rich="guestIntroHtml">
        Each user brings their <strong>own Google OAuth Client ID &amp; Secret</strong> and chooses a <strong>folder + Google Sheet on their own Google Drive</strong>.
        Your credentials are encrypted and strictly isolated per email (never shared with anyone else), with no 100-user limit and full Zero-Knowledge encryption inside official Bitwarden clients.
      </p>

      <div class="grid">
        <div class="step-box">
          <strong data-i18n="step1Title">Step 1: Create Your OAuth Client</strong>
          <p data-i18n-rich="step1DescHtml">Get a free Client ID &amp; Secret in Google Cloud Console with minimal <code>drive.file</code> scope.</p>
        </div>
        <div class="step-box">
          <strong data-i18n="step2Title">Step 2: Pick Folder &amp; Sheet</strong>
          <p data-i18n="step2Desc">Create a new folder + Google Sheet or select an existing Sheet on your Drive.</p>
        </div>
        <div class="step-box">
          <strong data-i18n="step3Title">Step 3: Open Bitwarden App</strong>
          <p data-i18n="step3Desc">Paste the Server URL into Chrome Extension, Desktop (Win/Mac), or Mobile apps.</p>
        </div>
      </div>

      <label data-i18n="redirectUriLabel">Authorized Redirect URI (paste into your Google Cloud Console)</label>
      <div class="code-box">
        <span id="redirectUriText"></span>
        <button id="copyRedirectBtn" type="button" class="btn btn-secondary btn-sm" data-i18n="copyBtn">Copy</button>
      </div>

      <div id="backupRedirectBlock" class="hidden">
        <label data-i18n="backupRedirectUriLabel">Backup Redirect URI (also add this for automatic backup server login)</label>
        <div class="code-box">
          <span id="backupRedirectUriText"></span>
          <button id="copyBackupRedirectBtn" type="button" class="btn btn-secondary btn-sm" data-i18n="copyBtn">Copy</button>
        </div>
      </div>

      <details class="guide">
        <summary data-i18n="guideSummary">📖 Quick 1-Minute Guide to Get Your Own Google OAuth Client ID &amp; Secret</summary>
        <ol>
          <li data-i18n-rich="guideLi1Html">Open <a href="https://console.cloud.google.com/" target="_blank" rel="noopener noreferrer" class="link-accent">Google Cloud Console</a> → create a new Project (free).</li>
          <li data-i18n-rich="guideLi2Html">Go to <strong>APIs &amp; Services → Library</strong> → enable both <strong>Google Drive API</strong> and <strong>Google Sheets API</strong>.</li>
          <li data-i18n-rich="guideLi3Html">Open <strong>Google Auth Platform</strong> (or <strong>OAuth consent screen</strong>) → choose <strong>External</strong> → add scopes <code>openid</code>, <code>email</code>, <code>https://www.googleapis.com/auth/drive.file</code> → add your Gmail to <strong>Audience → Test users</strong> (no Google app verification needed).</li>
          <li data-i18n-rich="guideLi4Html">Open <strong>Clients / Credentials → Create OAuth client ID</strong> (<strong>Web application</strong>) → add both the <strong>Authorized Redirect URI</strong> and <strong>Backup Redirect URI</strong> shown above → paste your <strong>Client ID</strong> and <strong>Client Secret</strong> below.</li>
        </ol>
      </details>

      <label for="byoClientId" data-i18n="clientIdLabel">Google OAuth Client ID</label>
      <input id="byoClientId" type="text" placeholder="123456789-xxxx.apps.googleusercontent.com" />

      <label for="byoClientSecret" data-i18n="clientSecretLabel">Google OAuth Client Secret (AES-256-GCM encrypted per email, wiped on Disconnect)</label>
      <input id="byoClientSecret" type="password" autocomplete="off" placeholder="GOCSPX-..." />

      <div class="row mt-18">
        <button id="byoStartBtn" type="button" class="btn btn-primary" data-i18n="byoStartBtn">Sign in with Your Own Google OAuth</button>
      </div>

      <div id="serverOAuthSection" class="divider hidden">
        <a href="/portal/auth/google" class="btn btn-secondary" data-i18n="serverOAuthBtn">Or use shared Server OAuth</a>
      </div>
    </div>

    <!-- Authenticated view -->
    <div id="authedView" class="hidden">
      <div class="card">
        <h2>
          <span data-i18n="storageCardHeading">📁 Google Sheet Storage Status</span>
          <span id="bindingStatusBadge" class="badge warn" data-i18n="statusNotConnected">No Sheet Selected</span>
        </h2>
        <div id="bindingDetails" class="hidden">
          <div class="grid">
            <div class="step-box">
              <strong data-i18n="boundFolderLabel">Storage Folder</strong>
              <p id="boundFolderName">—</p>
            </div>
            <div class="step-box">
              <strong data-i18n="boundSheetLabel">Google Sheet</strong>
              <p id="boundSheetName">—</p>
            </div>
            <div class="step-box">
              <strong>Spreadsheet ID</strong>
              <p id="boundSheetId" class="break-all">—</p>
            </div>
          </div>
          <div class="row">
            <a id="openSheetLink" href="#" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="openSheetBtn">Open Google Sheet ↗</a>
            <button id="disconnectBtn" class="btn btn-danger" data-i18n="disconnectBtn">Disconnect Google Sheet</button>
          </div>
        </div>
      </div>

      <div class="card">
        <h2 data-i18n="pickerCardHeading">⚙️ Choose or Create Your Vault Google Sheet</h2>
        <div class="tabs">
          <button class="tab active" data-tab="create" data-i18n="tabCreate">Create Folder &amp; Sheet</button>
          <button class="tab" data-tab="existing" data-i18n="tabExisting">Pick Existing Sheet</button>
          <button class="tab" data-tab="manual" data-i18n="tabManual">Enter Spreadsheet ID</button>
        </div>

        <div id="rebindVerifyBlock" class="divider hidden">
          <label for="rebindMasterPassword" data-i18n="rebindPwLabel">Owner Verification (required to switch Sheet, switch OAuth client, or lock Google Identity)</label>
          <input id="rebindMasterPassword" type="password" autocomplete="current-password" data-i18n-placeholder="rebindPwPlaceholder" placeholder="Enter your Bitwarden Master Password (hashed locally in browser)" />
          <div id="rebindArgonFallback" class="hidden mt-12">
            <label for="rebindPasswordHash" data-i18n="rebindHashLabel">Argon2id Master Password Hash (for Argon2id accounts)</label>
            <input id="rebindPasswordHash" type="password" autocomplete="off" data-i18n-placeholder="rebindHashPlaceholder" placeholder="Paste masterPasswordHash or switch KDF to PBKDF2 temporarily" />
          </div>
          <div id="legacySubVerifyRow" class="row hidden">
            <button id="verifyOwnerSubBtn" type="button" class="btn btn-primary" data-i18n="verifyOwnerSubBtn">Verify Owner &amp; Lock Google Identity</button>
          </div>
        </div>

        <div id="tab-create">
          <label for="existingFolderSelect" data-i18n="existingFolderLabel">Choose an existing parent folder (or create a new one below)</label>
          <select id="existingFolderSelect">
            <option value="" data-i18n="defaultFolderOpt">-- Create new folder / Save in Drive root --</option>
          </select>

          <label for="newFolderName" data-i18n="newFolderLabel">New folder name (if no existing folder is selected)</label>
          <input id="newFolderName" type="text" value="SheetWarden_Vault" data-i18n-placeholder="folderNamePlaceholder" placeholder="Example: SheetWarden_Vault" />

          <label for="newSheetName" data-i18n="newSheetLabel">Google Sheet name</label>
          <input id="newSheetName" type="text" value="SheetWarden_Vault" data-i18n-placeholder="sheetNamePlaceholder" placeholder="Example: SheetWarden_Vault" />

          <div id="confirmNewVaultRow" class="hidden mt-12">
            <label class="checkbox-inline">
              <input id="confirmNewVaultCheckbox" type="checkbox" />
              <span data-i18n="confirmNewVaultLabel">Confirm switching my registered account to a brand-new empty Sheet (active sessions will be revoked).</span>
            </label>
          </div>

          <div class="row">
            <button id="createVaultBtn" class="btn btn-primary" data-i18n="createVaultBtn">Create Folder &amp; Initialize Sheet</button>
            <button id="refreshDriveBtn" class="btn btn-secondary" data-i18n="refreshDriveBtn">Reload Drive List</button>
          </div>
        </div>

        <div id="tab-existing" class="hidden">
          <label for="existingSheetSelect" data-i18n="existingSheetLabel">Available Google Sheets</label>
          <select id="existingSheetSelect">
            <option value="" data-i18n="loadingOpt">-- Loading... --</option>
          </select>
          <div class="row">
            <button id="selectExistingBtn" class="btn btn-primary" data-i18n="selectExistingBtn">Connect Selected Sheet</button>
            <button id="pickerBtn" class="btn btn-secondary hidden" data-i18n="pickerBtn">Open Google Picker</button>
          </div>
        </div>

        <div id="tab-manual" class="hidden">
          <label for="manualSheetId" data-i18n="manualSheetLabel">Paste Spreadsheet ID or Google Sheet URL</label>
          <input id="manualSheetId" type="text" data-i18n-placeholder="manualSheetPlaceholder" placeholder="https://docs.google.com/spreadsheets/d/1AbC.../edit or 1AbC..." />
          <div class="row">
            <button id="selectManualBtn" class="btn btn-primary" data-i18n="selectManualBtn">Verify &amp; Connect</button>
          </div>
        </div>
      </div>

      <div class="card">
        <h2 data-i18n="bwCardHeading">🚀 Connect Official Bitwarden Clients</h2>
        <p class="muted-compact" data-i18n-rich="bwCardIntroHtml">
          Open <strong>Bitwarden Extension</strong> (Chrome/Edge/Firefox), <strong>Bitwarden Desktop</strong> (Windows/macOS), or <strong>Bitwarden Mobile</strong> (iOS/Android):
        </p>
        <label data-i18n="serverUrlLabel">Server URL (Choose "Self-hosted" on the login screen and paste this URL)</label>
        <div class="code-box">
          <span id="serverUrlText"></span>
          <button id="copyUrlBtn" class="btn btn-secondary btn-sm" data-i18n="copyBtn">Copy</button>
        </div>

        <div id="backupServerUrlBlock" class="hidden">
          <label data-i18n="backupServerUrlLabel">Backup Server URL (use if the primary domain is unreachable)</label>
          <div class="code-box">
            <span id="backupServerUrlText"></span>
            <button id="copyBackupUrlBtn" class="btn btn-secondary btn-sm" data-i18n="copyBtn">Copy</button>
          </div>
        </div>

        <label data-i18n="bwEmailLabel">Email for Bitwarden Account Registration / Login</label>
        <div class="code-box">
          <span id="bitwardenEmailText"></span>
          <button id="copyEmailBtn" class="btn btn-secondary btn-sm" data-i18n="copyBtn">Copy</button>
        </div>

        <div id="regCodePendingBlock" class="hidden mt-14">
          <label data-i18n-rich="regCodeLabelHtml">Registration Code (5 min) — Copy &amp; paste this code into the <strong>Name</strong> field when clicking <strong>Create account</strong> in Bitwarden (automatically removed after registration; use Master password hint normally for your own hint).</label>
          <div class="code-box">
            <span id="regCodeText" class="reg-code-value">—</span>
            <div class="reg-actions">
              <button id="copyRegCodeBtn" type="button" class="btn btn-secondary btn-sm" data-i18n="copyBtn">Copy</button>
              <button id="regenRegCodeBtn" type="button" class="btn btn-secondary btn-sm" data-i18n="regenRegCodeBtn">Generate New Code (5 min)</button>
            </div>
          </div>
          <p id="regCodeMeta" class="reg-code-meta"></p>
        </div>

        <div id="regCodeDoneBlock" class="hidden mt-14">
          <span class="badge ok" data-i18n="regCodeDoneText">✓ Bitwarden account registered — new signups for this email are permanently locked.</span>
          <div id="portalHintBlock" class="mt-12">
            <label data-i18n="portalHintLabel">Master Password Hint (protected by your Google login — never emailed or public)</label>
            <div class="code-box">
              <span id="portalHintText" class="hint-text-muted" data-i18n="portalHintHidden">Hidden</span>
              <button id="toggleHintBtn" type="button" class="btn btn-secondary btn-sm" data-i18n="showHintBtn">Show Saved Hint</button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Official Open-Source Bitwarden Client Downloads (always visible) -->
    <div class="card">
      <h2 data-i18n="downloadCardHeading">📦 Download Official Open-Source Bitwarden Clients</h2>
      <p class="muted-compact" data-i18n="downloadCardIntro">
        Hugo Password Manager works directly with official open-source Bitwarden apps (Chrome/Edge/Firefox, Windows/macOS/Linux, iOS/Android). Choose Self-hosted and enter your Server URL above.
      </p>
      <div class="row">
        <a href="https://bitwarden.com/download/" target="_blank" rel="noopener noreferrer" class="btn btn-primary" data-i18n="dlAllBtn">All Official Downloads ↗</a>
        <a href="https://chromewebstore.google.com/detail/bitwarden-password-manage/nngceckbapebfimnlniiiahkandclblb" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlChromeBtn">Chrome / Edge / Brave ↗</a>
        <a href="https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlFirefoxBtn">Firefox Add-on ↗</a>
        <a href="https://github.com/bitwarden/clients/releases" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlDesktopBtn">Desktop (Win / macOS / Linux — GitHub) ↗</a>
        <a href="https://apps.apple.com/app/bitwarden-password-manager/id1137397744" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlIosBtn">iOS App Store ↗</a>
        <a href="https://play.google.com/store/apps/details?id=com.x8bit.bitwarden" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlAndroidPlayBtn">Android Google Play ↗</a>
        <a href="https://mobileapp.bitwarden.com/fdroid/" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlAndroidFdroidBtn">Android F-Droid (Open-Source) ↗</a>
        <a href="https://github.com/bitwarden/clients" target="_blank" rel="noopener noreferrer" class="btn btn-secondary" data-i18n="dlSourceBtn">Bitwarden Source Code (GitHub) ↗</a>
      </div>
    </div>
  </div>
  <script src="/portal/assets/kdf.js" defer></script>
  <script src="/portal/assets/portal.js" defer></script>
</body>
</html>`;
}
