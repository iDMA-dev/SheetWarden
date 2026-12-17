export function renderPortalHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Hugo Password Manager — BYO Google Sheet Vault (Bitwarden-Compatible)</title>
  <style>
    :root {
      --bg: #0b1020;
      --card: #131b31;
      --card-2: #192440;
      --border: #263459;
      --text: #eef2ff;
      --muted: #94a3b8;
      --primary: #3b82f6;
      --primary-hover: #2563eb;
      --success: #10b981;
      --danger: #ef4444;
      --warn: #f59e0b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top right, #172554 0%, var(--bg) 55%);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.5;
    }
    .container {
      max-width: 860px;
      margin: 0 auto;
      padding: 32px 20px 64px;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      margin-bottom: 28px;
      flex-wrap: wrap;
    }
    .header-right {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .lang-switch {
      display: inline-flex;
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 3px;
      gap: 3px;
    }
    .lang-btn {
      border: none;
      background: transparent;
      color: var(--muted);
      padding: 5px 10px;
      border-radius: 7px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      transition: 0.15s ease;
    }
    .lang-btn:hover { color: var(--text); }
    .lang-btn.active {
      background: var(--primary);
      color: #fff;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .logo {
      width: 42px;
      height: 42px;
      border-radius: 12px;
      background: linear-gradient(135deg, #3b82f6, #06b6d4);
      display: grid;
      place-items: center;
      font-weight: 800;
      font-size: 20px;
      color: #fff;
      box-shadow: 0 8px 24px rgba(59,130,246,0.35);
    }
    h1 { margin: 0; font-size: 22px; }
    .subtitle { margin: 2px 0 0; color: var(--muted); font-size: 13px; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 24px;
      margin-bottom: 20px;
      box-shadow: 0 10px 30px rgba(0,0,0,0.25);
    }
    .card h2 {
      margin: 0 0 10px;
      font-size: 17px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: rgba(59,130,246,0.16);
      color: #93c5fd;
      border: 1px solid rgba(59,130,246,0.3);
    }
    .badge.ok {
      background: rgba(16,185,129,0.16);
      color: #6ee7b7;
      border-color: rgba(16,185,129,0.35);
    }
    .badge.warn {
      background: rgba(245,158,11,0.15);
      color: #fcd34d;
      border-color: rgba(245,158,11,0.35);
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding: 10px 16px;
      border-radius: 10px;
      border: 1px solid transparent;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
      text-decoration: none;
      transition: 0.15s ease;
    }
    .btn-primary {
      background: var(--primary);
      color: #fff;
    }
    .btn-primary:hover { background: var(--primary-hover); }
    .btn-secondary {
      background: var(--card-2);
      color: var(--text);
      border-color: var(--border);
    }
    .btn-secondary:hover { border-color: #475569; }
    .btn-danger {
      background: rgba(239,68,68,0.15);
      color: #fca5a5;
      border-color: rgba(239,68,68,0.35);
    }
    .btn-danger:hover { background: rgba(239,68,68,0.25); }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 14px;
      margin-top: 14px;
    }
    .step-box {
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }
    .step-box strong { display: block; margin-bottom: 6px; font-size: 14px; }
    .step-box p { margin: 0; color: var(--muted); font-size: 13px; }
    label {
      display: block;
      font-size: 13px;
      color: var(--muted);
      margin-bottom: 6px;
      margin-top: 12px;
    }
    input, select {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #0d1427;
      color: var(--text);
      font-size: 14px;
    }
    input:focus, select:focus {
      outline: none;
      border-color: var(--primary);
    }
    .row {
      display: flex;
      gap: 10px;
      align-items: center;
      flex-wrap: wrap;
      margin-top: 14px;
    }
    .code-box {
      background: #090e1c;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      word-break: break-all;
    }
    .toast {
      padding: 12px 16px;
      border-radius: 10px;
      margin-bottom: 16px;
      font-size: 14px;
      display: none;
    }
    .toast.show { display: block; }
    .toast.ok { background: rgba(16,185,129,0.16); border: 1px solid rgba(16,185,129,0.4); color: #a7f3d0; }
    .toast.err { background: rgba(239,68,68,0.16); border: 1px solid rgba(239,68,68,0.4); color: #fecaca; }
    .hidden { display: none !important; }
    .tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
    .tab {
      padding: 8px 14px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--card-2);
      color: var(--muted);
      cursor: pointer;
      font-size: 13px;
      font-weight: 600;
    }
    .tab.active {
      background: rgba(59,130,246,0.2);
      color: #fff;
      border-color: var(--primary);
    }
    details.guide {
      background: #0d1427;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 12px 16px;
      margin-top: 14px;
    }
    details.guide summary {
      cursor: pointer;
      font-weight: 600;
      font-size: 14px;
      color: #93c5fd;
    }
    details.guide ol {
      margin: 10px 0 4px 18px;
      padding: 0;
      color: var(--muted);
      font-size: 13px;
    }
    details.guide li { margin-bottom: 6px; }
    .divider {
      border-top: 1px solid var(--border);
      margin: 18px 0;
      padding-top: 16px;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="brand">
        <div class="logo">H</div>
        <div>
          <h1>Hugo Password Manager — BYO Google Sheet Vault</h1>
          <p class="subtitle" data-i18n-html="subtitleHtml">
            Open-Source Zero-Knowledge Vault • Stored in your own Google Drive •
            <a href="https://github.com/iDMA-dev/SheetWarden" target="_blank" rel="noopener" style="color:#93c5fd;">GitHub Source ↗</a>
          </p>
        </div>
      </div>
      <div class="header-right">
        <div class="lang-switch" role="group" aria-label="Language">
          <button type="button" class="lang-btn active" id="langEnBtn" data-lang="en">EN</button>
          <button type="button" class="lang-btn" id="langViBtn" data-lang="vi">VI</button>
        </div>
        <div id="headerActions" class="row hidden" style="margin-top:0">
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
      <p style="color: var(--muted); margin-top: 6px;" data-i18n-html="guestIntroHtml">
        Each user brings their <strong>own Google OAuth Client ID &amp; Secret</strong> and chooses a <strong>folder + Google Sheet on their own Google Drive</strong>.
        Your credentials are encrypted and strictly isolated per email (never shared with anyone else), with no 100-user limit and full Zero-Knowledge encryption inside official Bitwarden clients.
      </p>

      <div class="grid">
        <div class="step-box">
          <strong data-i18n="step1Title">Step 1: Create Your OAuth Client</strong>
          <p data-i18n-html="step1DescHtml">Get a free Client ID &amp; Secret in Google Cloud Console with minimal <code>drive.file</code> scope.</p>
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
        <button id="copyRedirectBtn" type="button" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="copyBtn">Copy</button>
      </div>

      <div id="backupRedirectBlock" class="hidden">
        <label data-i18n="backupRedirectUriLabel">Backup Redirect URI (also add this for automatic backup server login)</label>
        <div class="code-box">
          <span id="backupRedirectUriText"></span>
          <button id="copyBackupRedirectBtn" type="button" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="copyBtn">Copy</button>
        </div>
      </div>

      <details class="guide">
        <summary data-i18n="guideSummary">📖 Quick 1-Minute Guide to Get Your Own Google OAuth Client ID &amp; Secret</summary>
        <ol>
          <li data-i18n-html="guideLi1Html">Open <a href="https://console.cloud.google.com/" target="_blank" rel="noopener" style="color:#93c5fd;">Google Cloud Console</a> → create a new Project (free).</li>
          <li data-i18n-html="guideLi2Html">Go to <strong>APIs &amp; Services → Library</strong> → enable both <strong>Google Drive API</strong> and <strong>Google Sheets API</strong>.</li>
          <li data-i18n-html="guideLi3Html">Open <strong>Google Auth Platform</strong> (or <strong>OAuth consent screen</strong>) → choose <strong>External</strong> → add scopes <code>openid</code>, <code>email</code>, <code>https://www.googleapis.com/auth/drive.file</code> → add your Gmail to <strong>Audience → Test users</strong> (no Google app verification needed).</li>
          <li data-i18n-html="guideLi4Html">Open <strong>Clients / Credentials → Create OAuth client ID</strong> (<strong>Web application</strong>) → add both the <strong>Authorized Redirect URI</strong> and <strong>Backup Redirect URI</strong> shown above → paste your <strong>Client ID</strong> and <strong>Client Secret</strong> below.</li>
        </ol>
      </details>

      <label for="byoClientId" data-i18n="clientIdLabel">Google OAuth Client ID</label>
      <input id="byoClientId" type="text" placeholder="123456789-xxxx.apps.googleusercontent.com" />

      <label for="byoClientSecret" data-i18n="clientSecretLabel">Google OAuth Client Secret (AES-256-GCM encrypted per email, wiped on Disconnect)</label>
      <input id="byoClientSecret" type="password" autocomplete="off" placeholder="GOCSPX-..." />

      <div class="row" style="margin-top: 18px;">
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
              <p id="boundSheetId" style="word-break:break-all;">—</p>
            </div>
          </div>
          <div class="row">
            <a id="openSheetLink" href="#" target="_blank" rel="noopener" class="btn btn-secondary" data-i18n="openSheetBtn">Open Google Sheet ↗</a>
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

        <div id="tab-create">
          <label for="existingFolderSelect" data-i18n="existingFolderLabel">Choose an existing parent folder (or create a new one below)</label>
          <select id="existingFolderSelect">
            <option value="" data-i18n="defaultFolderOpt">-- Create new folder / Save in Drive root --</option>
          </select>

          <label for="newFolderName" data-i18n="newFolderLabel">New folder name (if no existing folder is selected)</label>
          <input id="newFolderName" type="text" value="SheetWarden_Vault" data-i18n-placeholder="folderNamePlaceholder" placeholder="Example: SheetWarden_Vault" />

          <label for="newSheetName" data-i18n="newSheetLabel">Google Sheet name</label>
          <input id="newSheetName" type="text" value="SheetWarden_Vault" data-i18n-placeholder="sheetNamePlaceholder" placeholder="Example: SheetWarden_Vault" />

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
        <p style="color: var(--muted); margin-top: 4px;" data-i18n-html="bwCardIntroHtml">
          Open <strong>Bitwarden Extension</strong> (Chrome/Edge/Firefox), <strong>Bitwarden Desktop</strong> (Windows/macOS), or <strong>Bitwarden Mobile</strong> (iOS/Android):
        </p>
        <label data-i18n="serverUrlLabel">Server URL (Choose "Self-hosted" on the login screen and paste this URL)</label>
        <div class="code-box">
          <span id="serverUrlText"></span>
          <button id="copyUrlBtn" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="copyBtn">Copy</button>
        </div>

        <div id="backupServerUrlBlock" class="hidden">
          <label data-i18n="backupServerUrlLabel">Backup Server URL (use if the primary domain is unreachable)</label>
          <div class="code-box">
            <span id="backupServerUrlText"></span>
            <button id="copyBackupUrlBtn" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="copyBtn">Copy</button>
          </div>
        </div>

        <label data-i18n="bwEmailLabel">Email for Bitwarden Account Registration / Login</label>
        <div class="code-box">
          <span id="bitwardenEmailText"></span>
          <button id="copyEmailBtn" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="copyBtn">Copy</button>
        </div>

        <div id="regCodePendingBlock" class="hidden" style="margin-top: 14px;">
          <label data-i18n-html="regCodeLabelHtml">Registration Window (5 min) — <strong>Same device / Wi-Fi:</strong> click <strong>Create account</strong> in Bitwarden normally (no code needed; enter your real Name &amp; Hint). <strong>Different network / device:</strong> paste the fallback code below into <strong>Name</strong> or <strong>Master password hint</strong>.</label>
          <div class="code-box">
            <span id="regCodeText" style="font-size:16px;font-weight:700;letter-spacing:1.5px;color:#93c5fd;">—</span>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button id="copyRegCodeBtn" type="button" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="copyBtn">Copy</button>
              <button id="regenRegCodeBtn" type="button" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="regenRegCodeBtn">Open Registration (5 min)</button>
            </div>
          </div>
          <p id="regCodeMeta" style="color: var(--muted); font-size: 12px; margin: 6px 0 0;"></p>
        </div>

        <div id="regCodeDoneBlock" class="hidden" style="margin-top: 14px;">
          <span class="badge ok" data-i18n="regCodeDoneText">✓ Bitwarden account registered — new signups for this email are permanently locked.</span>
          <div id="portalHintBlock" style="margin-top: 12px;">
            <label data-i18n="portalHintLabel">Master Password Hint (protected by your Google login — never emailed or public)</label>
            <div class="code-box">
              <span id="portalHintText" style="color: var(--muted);" data-i18n="portalHintHidden">Hidden</span>
              <button id="toggleHintBtn" type="button" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;" data-i18n="showHintBtn">Show Saved Hint</button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Official Open-Source Bitwarden Client Downloads (always visible) -->
    <div class="card">
      <h2 data-i18n="downloadCardHeading">📦 Download Official Open-Source Bitwarden Clients</h2>
      <p style="color: var(--muted); margin-top: 4px;" data-i18n="downloadCardIntro">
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

  <script>
    const $ = (id) => document.getElementById(id);
    const LANG_STORAGE_KEY = 'hugo_portal_lang';
    let currentState = null;
    let currentLang = 'en';
    let hintVisible = false;
    let cachedHint = undefined;

    const I18N = {
      vi: {
        subtitleHtml: 'Open-Source Zero-Knowledge Vault • Dữ liệu lưu trên Google Drive của chính bạn • <a href="https://github.com/iDMA-dev/SheetWarden" target="_blank" rel="noopener" style="color:#93c5fd;">GitHub Source ↗</a>',
        logoutBtn: 'Đăng xuất Portal',
        guestHeading: '🔐 Kết nối Google Drive với OAuth App của chính bạn',
        guestIntroHtml: 'Mỗi người dùng tự dùng <strong>Google OAuth Client ID &amp; Secret riêng</strong> và chọn <strong>thư mục + file Google Sheet trên Drive của chính mình</strong>. Khóa của bạn được mã hóa tách biệt theo từng email (không chia sẻ cho người khác), không giới hạn 100 người dùng, và mọi mật khẩu đều được mã hóa Zero-Knowledge ngay trên app Bitwarden.',
        step1Title: 'Bước 1: Tạo OAuth Client riêng',
        step1DescHtml: 'Lấy Client ID &amp; Secret miễn phí trên Google Cloud Console với quyền tối thiểu <code>drive.file</code>.',
        step2Title: 'Bước 2: Chọn thư mục & Sheet',
        step2Desc: 'Tạo mới thư mục + Google Sheet hoặc chọn file Sheet có sẵn trên Drive của bạn.',
        step3Title: 'Bước 3: Mở App Bitwarden',
        step3Desc: 'Dán Server URL vào Extension Chrome, Desktop Win/Mac hoặc Mobile để dùng ngay.',
        redirectUriLabel: 'Authorized Redirect URI (dán URL này vào Google Cloud Console của bạn)',
        backupRedirectUriLabel: 'Backup Redirect URI (thêm thêm để dự phòng khi dùng Server dự phòng)',
        copyBtn: 'Copy',
        guideSummary: '📖 Hướng dẫn nhanh 1 phút lấy Google OAuth Client ID & Secret của riêng bạn',
        guideLi1Html: 'Mở <a href="https://console.cloud.google.com/" target="_blank" rel="noopener" style="color:#93c5fd;">Google Cloud Console</a> → tạo 1 Project mới (miễn phí).',
        guideLi2Html: 'Vào <strong>APIs &amp; Services → Library</strong> → bật cả <strong>Google Drive API</strong> và <strong>Google Sheets API</strong>.',
        guideLi3Html: 'Vào <strong>Google Auth Platform</strong> (hoặc <strong>OAuth consent screen</strong>) → chọn <strong>External</strong> → thêm đúng 3 scope <code>openid</code>, <code>email</code>, <code>https://www.googleapis.com/auth/drive.file</code> → thêm Gmail của bạn vào <strong>Audience → Test users</strong> (không cần xin Google duyệt App).',
        guideLi4Html: 'Vào <strong>Clients / Credentials → Create OAuth client ID</strong> (loại <strong>Web application</strong>) → dán cả <strong>Authorized Redirect URI</strong> và <strong>Backup Redirect URI</strong> ở trên vào → copy <strong>Client ID</strong> và <strong>Client Secret</strong> xuống bên dưới.',
        clientIdLabel: 'Google OAuth Client ID',
        clientSecretLabel: 'Google OAuth Client Secret (mã hóa AES-256-GCM theo email của bạn, xóa sạch khi Ngắt kết nối)',
        byoStartBtn: 'Đăng nhập bằng Google OAuth của riêng bạn',
        serverOAuthBtn: 'Hoặc dùng nhanh OAuth chung của Server',
        storageCardHeading: '📁 Trạng thái Google Sheet lưu trữ',
        statusConnected: 'Đã kết nối',
        statusNotConnected: 'Chưa chọn Sheet',
        boundFolderLabel: 'Thư mục lưu',
        boundSheetLabel: 'File Google Sheet',
        driveRootFallback: 'Gốc Google Drive',
        openSheetBtn: 'Mở Google Sheet ↗',
        disconnectBtn: 'Ngắt kết nối Google Sheet',
        pickerCardHeading: '⚙️ Chọn hoặc tạo Google Sheet lưu Vault',
        tabCreate: 'Tạo mới Thư mục & Sheet',
        tabExisting: 'Chọn Sheet có sẵn',
        tabManual: 'Nhập Spreadsheet ID',
        existingFolderLabel: 'Chọn thư mục cha có sẵn (hoặc tạo mới ở dưới)',
        defaultFolderOpt: '-- Tạo thư mục mới / Lưu ở gốc Drive --',
        newFolderLabel: 'Tên thư mục mới (nếu không chọn thư mục ở trên)',
        folderNamePlaceholder: 'Ví dụ: SheetWarden_Vault',
        newSheetLabel: 'Tên file Google Sheet',
        sheetNamePlaceholder: 'Ví dụ: SheetWarden_Vault',
        createVaultBtn: 'Tạo Thư mục & Khởi tạo Sheet',
        refreshDriveBtn: 'Tải lại danh sách Drive',
        existingSheetLabel: 'Danh sách Google Sheet khả dụng',
        loadingOpt: '-- Đang tải... --',
        selectExistingSheetOpt: '-- Chọn 1 Google Sheet --',
        selectExistingBtn: 'Kết nối Sheet đã chọn',
        pickerBtn: 'Mở Google Picker',
        manualSheetLabel: 'Dán Spreadsheet ID hoặc URL Google Sheet',
        manualSheetPlaceholder: 'https://docs.google.com/spreadsheets/d/1AbC.../edit hoặc 1AbC...',
        selectManualBtn: 'Kiểm tra & Kết nối',
        bwCardHeading: '🚀 Kết nối App Bitwarden chính chủ',
        bwCardIntroHtml: 'Mở <strong>Bitwarden Extension</strong> (Chrome/Edge/Firefox), <strong>Bitwarden Desktop</strong> (Windows/macOS) hoặc <strong>Bitwarden Mobile</strong> (iOS/Android):',
        serverUrlLabel: 'Server URL (Chọn "Self-hosted" ở màn hình đăng nhập và dán URL này)',
        backupServerUrlLabel: 'Backup Server URL (dùng khi Server chính gặp sự cố)',
        bwEmailLabel: 'Email dùng để Tạo tài khoản / Đăng nhập trên Bitwarden',
        oauthOwnBadge: 'OAuth riêng của bạn',
        oauthServerBadge: 'Server OAuth',
        toastDriveErr: 'Không tải được danh sách Drive: ',
        toastCreateOk: 'Đã tạo và cấu hình Google Sheet thành công!',
        toastMissingId: 'Vui lòng chọn hoặc nhập Spreadsheet ID.',
        toastConnectOk: 'Đã kết nối Google Sheet thành công!',
        confirmDisconnect: 'Ngắt kết nối Google Sheet khỏi server này? (File trên Drive của bạn vẫn giữ nguyên)',
        toastDisconnectOk: 'Đã ngắt kết nối và xóa token khỏi server.',
        toastCopyRedirect: 'Đã copy Authorized Redirect URI!',
        toastCopyBackupRedirect: 'Đã copy Backup Redirect URI!',
        toastMissingOAuth: 'Vui lòng nhập đầy đủ Google OAuth Client ID và Client Secret.',
        toastCopyUrl: 'Đã copy Server URL!',
        toastCopyBackupUrl: 'Đã copy Backup Server URL!',
        toastCopyEmail: 'Đã copy Email!',
        regCodeLabelHtml: 'Cổng đăng ký (5 phút) — <strong>Cùng máy / cùng Wi-Fi:</strong> cứ bấm <strong>Create account</strong> trên Bitwarden bình thường (không cần dán mã, tự do điền Tên &amp; Gợi ý mật khẩu). <strong>Khác mạng / thiết bị khác:</strong> dán mã dự phòng bên dưới vào ô <strong>Name</strong> hoặc <strong>Master password hint</strong>.',
        regenRegCodeBtn: 'Mở cổng đăng ký (5 phút)',
        regCodeDoneText: '✓ Tài khoản Bitwarden đã tạo — đã khóa đăng ký mới cho email này.',
        portalHintLabel: 'Gợi ý Master Password (chỉ xem được sau khi đăng nhập Google — không gửi email hay lộ công khai)',
        portalHintHidden: 'Đang ẩn',
        portalHintEmpty: 'Tài khoản này chưa lưu gợi ý Master Password.',
        showHintBtn: 'Xem gợi ý đã lưu',
        hideHintBtn: 'Ẩn gợi ý',
        regCodeExpiredText: 'Cổng đăng ký đang khóa. Bấm "Mở cổng đăng ký (5 phút)" trước khi bấm Create account trên Bitwarden.',
        regCodeValidUntilPrefix: 'Đang mở 5 phút — tự xác thực cùng mạng (tự đóng lúc ',
        toastCopyRegCode: 'Đã copy Mã xác nhận đăng ký!',
        toastRegenRegCodeOk: 'Đã mở cổng đăng ký trong 5 phút!',
        regCodeEmpty: 'Đang khóa',
        downloadCardHeading: '📦 Tải ứng dụng Bitwarden mã nguồn mở chính chủ',
        downloadCardIntro: 'Hugo Password Manager tương thích trực tiếp với ứng dụng Bitwarden chính chủ (Chrome/Edge/Firefox, Windows/macOS/Linux, iOS/Android). Chọn Self-hosted và dán Server URL ở trên.',
        dlAllBtn: 'Trang tải chính thức ↗',
        dlChromeBtn: 'Chrome / Edge / Brave ↗',
        dlFirefoxBtn: 'Firefox Add-on ↗',
        dlDesktopBtn: 'Desktop (Win / macOS / Linux — GitHub) ↗',
        dlIosBtn: 'iOS App Store ↗',
        dlAndroidPlayBtn: 'Android Google Play ↗',
        dlAndroidFdroidBtn: 'Android F-Droid (Mã nguồn mở) ↗',
        dlSourceBtn: 'Mã nguồn Bitwarden (GitHub) ↗',
      },
      en: {
        subtitleHtml: 'Open-Source Zero-Knowledge Vault • Stored in your own Google Drive • <a href="https://github.com/iDMA-dev/SheetWarden" target="_blank" rel="noopener" style="color:#93c5fd;">GitHub Source ↗</a>',
        logoutBtn: 'Sign Out Portal',
        guestHeading: '🔐 Connect Your Google Drive with Your Own OAuth App',
        guestIntroHtml: 'Each user brings their <strong>own Google OAuth Client ID &amp; Secret</strong> and chooses a <strong>folder + Google Sheet on their own Google Drive</strong>. Your credentials are encrypted and strictly isolated per email (never shared with anyone else), with no 100-user limit and full Zero-Knowledge encryption inside official Bitwarden clients.',
        step1Title: 'Step 1: Create Your OAuth Client',
        step1DescHtml: 'Get a free Client ID &amp; Secret in Google Cloud Console with minimal <code>drive.file</code> scope.',
        step2Title: 'Step 2: Pick Folder & Sheet',
        step2Desc: 'Create a new folder + Google Sheet or select an existing Sheet on your Drive.',
        step3Title: 'Step 3: Open Bitwarden App',
        step3Desc: 'Paste the Server URL into Chrome Extension, Desktop (Win/Mac), or Mobile apps.',
        redirectUriLabel: 'Authorized Redirect URI (paste into your Google Cloud Console)',
        backupRedirectUriLabel: 'Backup Redirect URI (also add this for automatic backup server login)',
        copyBtn: 'Copy',
        guideSummary: '📖 Quick 1-Minute Guide to Get Your Own Google OAuth Client ID & Secret',
        guideLi1Html: 'Open <a href="https://console.cloud.google.com/" target="_blank" rel="noopener" style="color:#93c5fd;">Google Cloud Console</a> → create a new Project (free).',
        guideLi2Html: 'Go to <strong>APIs &amp; Services → Library</strong> → enable both <strong>Google Drive API</strong> and <strong>Google Sheets API</strong>.',
        guideLi3Html: 'Open <strong>Google Auth Platform</strong> (or <strong>OAuth consent screen</strong>) → choose <strong>External</strong> → add scopes <code>openid</code>, <code>email</code>, <code>https://www.googleapis.com/auth/drive.file</code> → add your Gmail to <strong>Audience → Test users</strong> (no Google app verification needed).',
        guideLi4Html: 'Open <strong>Clients / Credentials → Create OAuth client ID</strong> (<strong>Web application</strong>) → add both the <strong>Authorized Redirect URI</strong> and <strong>Backup Redirect URI</strong> shown above → paste your <strong>Client ID</strong> and <strong>Client Secret</strong> below.',
        clientIdLabel: 'Google OAuth Client ID',
        clientSecretLabel: 'Google OAuth Client Secret (AES-256-GCM encrypted per email, wiped on Disconnect)',
        byoStartBtn: 'Sign in with Your Own Google OAuth',
        serverOAuthBtn: 'Or use shared Server OAuth',
        storageCardHeading: '📁 Google Sheet Storage Status',
        statusConnected: 'Connected',
        statusNotConnected: 'No Sheet Selected',
        boundFolderLabel: 'Storage Folder',
        boundSheetLabel: 'Google Sheet',
        driveRootFallback: 'Google Drive Root',
        openSheetBtn: 'Open Google Sheet ↗',
        disconnectBtn: 'Disconnect Google Sheet',
        pickerCardHeading: '⚙️ Choose or Create Your Vault Google Sheet',
        tabCreate: 'Create Folder & Sheet',
        tabExisting: 'Pick Existing Sheet',
        tabManual: 'Enter Spreadsheet ID',
        existingFolderLabel: 'Choose an existing parent folder (or create a new one below)',
        defaultFolderOpt: '-- Create new folder / Save in Drive root --',
        newFolderLabel: 'New folder name (if no existing folder is selected)',
        folderNamePlaceholder: 'Example: SheetWarden_Vault',
        newSheetLabel: 'Google Sheet name',
        sheetNamePlaceholder: 'Example: SheetWarden_Vault',
        createVaultBtn: 'Create Folder & Initialize Sheet',
        refreshDriveBtn: 'Reload Drive List',
        existingSheetLabel: 'Available Google Sheets',
        loadingOpt: '-- Loading... --',
        selectExistingSheetOpt: '-- Select a Google Sheet --',
        selectExistingBtn: 'Connect Selected Sheet',
        pickerBtn: 'Open Google Picker',
        manualSheetLabel: 'Paste Spreadsheet ID or Google Sheet URL',
        manualSheetPlaceholder: 'https://docs.google.com/spreadsheets/d/1AbC.../edit or 1AbC...',
        selectManualBtn: 'Verify & Connect',
        bwCardHeading: '🚀 Connect Official Bitwarden Clients',
        bwCardIntroHtml: 'Open <strong>Bitwarden Extension</strong> (Chrome/Edge/Firefox), <strong>Bitwarden Desktop</strong> (Windows/macOS), or <strong>Bitwarden Mobile</strong> (iOS/Android):',
        serverUrlLabel: 'Server URL (Choose "Self-hosted" on the login screen and paste this URL)',
        backupServerUrlLabel: 'Backup Server URL (use if the primary domain is unreachable)',
        bwEmailLabel: 'Email for Bitwarden Account Registration / Login',
        oauthOwnBadge: 'Own Google OAuth',
        oauthServerBadge: 'Server OAuth',
        toastDriveErr: 'Failed to load Drive list: ',
        toastCreateOk: 'Google Sheet created and configured successfully!',
        toastMissingId: 'Please select or enter a Spreadsheet ID.',
        toastConnectOk: 'Connected Google Sheet successfully!',
        confirmDisconnect: 'Disconnect Google Sheet from this server? (Your file on Google Drive will stay untouched)',
        toastDisconnectOk: 'Disconnected and wiped tokens from this server.',
        toastCopyRedirect: 'Copied Authorized Redirect URI!',
        toastCopyBackupRedirect: 'Copied Backup Redirect URI!',
        toastMissingOAuth: 'Please enter both Google OAuth Client ID and Client Secret.',
        toastCopyUrl: 'Copied Server URL!',
        toastCopyBackupUrl: 'Copied Backup Server URL!',
        toastCopyEmail: 'Copied Email!',
        regCodeLabelHtml: 'Registration Window (5 min) — <strong>Same device / Wi-Fi:</strong> click <strong>Create account</strong> in Bitwarden normally (no code needed; enter your real Name &amp; Hint). <strong>Different network / device:</strong> paste the fallback code below into <strong>Name</strong> or <strong>Master password hint</strong>.',
        regenRegCodeBtn: 'Open Registration (5 min)',
        regCodeDoneText: '✓ Bitwarden account registered — new signups for this email are permanently locked.',
        portalHintLabel: 'Master Password Hint (protected by your Google login — never emailed or public)',
        portalHintHidden: 'Hidden',
        portalHintEmpty: 'No Master Password Hint was saved for this account.',
        showHintBtn: 'Show Saved Hint',
        hideHintBtn: 'Hide Hint',
        regCodeExpiredText: 'Registration is currently locked. Click "Open Registration (5 min)" before clicking Create account in Bitwarden.',
        regCodeValidUntilPrefix: 'Open for 5 minutes — same-network auto-verified (closes at ',
        toastCopyRegCode: 'Copied Registration Code!',
        toastRegenRegCodeOk: 'Registration window opened for 5 minutes!',
        regCodeEmpty: 'Locked',
        downloadCardHeading: '📦 Download Official Open-Source Bitwarden Clients',
        downloadCardIntro: 'Hugo Password Manager works directly with official open-source Bitwarden apps (Chrome/Edge/Firefox, Windows/macOS/Linux, iOS/Android). Choose Self-hosted and enter your Server URL above.',
        dlAllBtn: 'All Official Downloads ↗',
        dlChromeBtn: 'Chrome / Edge / Brave ↗',
        dlFirefoxBtn: 'Firefox Add-on ↗',
        dlDesktopBtn: 'Desktop (Win / macOS / Linux — GitHub) ↗',
        dlIosBtn: 'iOS App Store ↗',
        dlAndroidPlayBtn: 'Android Google Play ↗',
        dlAndroidFdroidBtn: 'Android F-Droid (Open-Source) ↗',
        dlSourceBtn: 'Bitwarden Source Code (GitHub) ↗',
      },
    };

    function t(key) {
      return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
    }

    function detectInitialLang() {
      const q = new URLSearchParams(window.location.search).get('lang');
      if (q === 'vi' || q === 'en') {
        try { localStorage.setItem(LANG_STORAGE_KEY, q); } catch {}
        return q;
      }
      try {
        const saved = localStorage.getItem(LANG_STORAGE_KEY);
        if (saved === 'vi' || saved === 'en') return saved;
      } catch {}
      return 'en';
    }

    function applyLanguage(lang, persist = true) {
      currentLang = lang === 'vi' ? 'vi' : 'en';
      document.documentElement.lang = currentLang;
      if (persist) {
        try { localStorage.setItem(LANG_STORAGE_KEY, currentLang); } catch {}
      }
      $('langViBtn').classList.toggle('active', currentLang === 'vi');
      $('langEnBtn').classList.toggle('active', currentLang === 'en');

      document.querySelectorAll('[data-i18n]').forEach((el) => {
        el.textContent = t(el.dataset.i18n);
      });
      document.querySelectorAll('[data-i18n-html]').forEach((el) => {
        el.innerHTML = t(el.dataset.i18nHtml);
      });
      document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
        el.placeholder = t(el.dataset.i18nPlaceholder);
      });

      if (currentState) {
        renderState(currentState);
      }
    }

    function showToast(msg, ok = true) {
      const el = $('toast');
      el.textContent = msg;
      el.className = 'toast show ' + (ok ? 'ok' : 'err');
    }

    function extractSpreadsheetId(input) {
      const trimmed = input.trim();
      const match = trimmed.match(/\\/spreadsheets\\/d\\/([a-zA-Z0-9-_]+)/);
      return match ? match[1] : trimmed;
    }

    async function api(path, opts = {}) {
      const res = await fetch(path, {
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
        ...opts,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || data.message || ('HTTP ' + res.status));
      return data;
    }

    async function loadDriveLists() {
      try {
        const [fRes, sRes] = await Promise.all([
          api('/portal/api/drive/folders'),
          api('/portal/api/drive/sheets'),
        ]);
        const fSel = $('existingFolderSelect');
        fSel.innerHTML = '<option value="" data-i18n="defaultFolderOpt"></option>';
        fSel.firstElementChild.textContent = t('defaultFolderOpt');
        for (const f of fRes.folders || []) {
          const opt = document.createElement('option');
          opt.value = f.id;
          opt.textContent = f.name;
          fSel.appendChild(opt);
        }

        const sSel = $('existingSheetSelect');
        sSel.innerHTML = '<option value="" data-i18n="selectExistingSheetOpt"></option>';
        sSel.firstElementChild.textContent = t('selectExistingSheetOpt');
        for (const s of sRes.sheets || []) {
          const opt = document.createElement('option');
          opt.value = s.id;
          opt.textContent = s.name + ' (' + s.id.slice(0, 8) + '...)';
          sSel.appendChild(opt);
        }
      } catch (e) {
        showToast(t('toastDriveErr') + e.message, false);
      }
    }

    function renderHintUi() {
      const hintEl = $('portalHintText');
      const btnEl = $('toggleHintBtn');
      if (!hintEl || !btnEl) return;
      if (!hintVisible) {
        hintEl.textContent = t('portalHintHidden');
        hintEl.style.color = 'var(--muted)';
        btnEl.textContent = t('showHintBtn');
        return;
      }
      if (cachedHint) {
        hintEl.textContent = cachedHint;
        hintEl.style.color = 'var(--text)';
      } else {
        hintEl.textContent = t('portalHintEmpty');
        hintEl.style.color = 'var(--muted)';
      }
      btnEl.textContent = t('hideHintBtn');
    }

    function renderState(me) {
      currentState = me;
      $('serverUrlText').textContent = window.location.origin;
      $('redirectUriText').textContent = window.location.origin + '/portal/auth/google/callback';

      const backupUrl = me.backupServerUrl && me.backupServerUrl !== window.location.origin
        ? me.backupServerUrl
        : null;
      if (backupUrl) {
        $('backupRedirectBlock').classList.remove('hidden');
        $('backupRedirectUriText').textContent = backupUrl + '/portal/auth/google/callback';
        $('backupServerUrlBlock').classList.remove('hidden');
        $('backupServerUrlText').textContent = backupUrl;
      } else {
        $('backupRedirectBlock').classList.add('hidden');
        $('backupServerUrlBlock').classList.add('hidden');
      }

      if (me.serverOAuthEnabled) {
        $('serverOAuthSection').classList.remove('hidden');
      } else {
        $('serverOAuthSection').classList.add('hidden');
      }

      if (!me.authenticated) {
        hintVisible = false;
        cachedHint = undefined;
        renderHintUi();
        $('guestView').classList.remove('hidden');
        $('authedView').classList.add('hidden');
        $('headerActions').classList.add('hidden');
        $('oauthModeBadge').classList.add('hidden');
        return;
      }

      $('guestView').classList.add('hidden');
      $('authedView').classList.remove('hidden');
      $('headerActions').classList.remove('hidden');
      $('userBadge').textContent = me.email;
      $('bitwardenEmailText').textContent = me.email;
      $('oauthModeBadge').classList.remove('hidden');
      $('oauthModeBadge').textContent = me.oauthMode === 'byo' ? t('oauthOwnBadge') : t('oauthServerBadge');

      if (me.pickerConfig && me.pickerConfig.enabled) {
        $('pickerBtn').classList.remove('hidden');
      }

      if (me.binding && me.binding.spreadsheetId) {
        $('bindingStatusBadge').textContent = t('statusConnected');
        $('bindingStatusBadge').className = 'badge ok';
        $('bindingDetails').classList.remove('hidden');
        $('boundFolderName').textContent = me.binding.folderName || t('driveRootFallback');
        $('boundSheetName').textContent = me.binding.spreadsheetName || 'Google Sheet';
        $('boundSheetId').textContent = me.binding.spreadsheetId;
        $('openSheetLink').href = 'https://docs.google.com/spreadsheets/d/' + encodeURIComponent(me.binding.spreadsheetId) + '/edit';

        if (me.registration && me.registration.registered) {
          $('regCodePendingBlock').classList.add('hidden');
          $('regCodeDoneBlock').classList.remove('hidden');
          renderHintUi();
        } else {
          hintVisible = false;
          cachedHint = undefined;
          renderHintUi();
          $('regCodePendingBlock').classList.remove('hidden');
          $('regCodeDoneBlock').classList.add('hidden');
          const code = me.registration && me.registration.code;
          $('regCodeText').textContent = code || t('regCodeEmpty');
          $('copyRegCodeBtn').disabled = !code;
          if (code && me.registration.expiresAt) {
            const expTime = new Date(me.registration.expiresAt).toLocaleTimeString();
            $('regCodeMeta').textContent = t('regCodeValidUntilPrefix') + expTime + ')';
          } else {
            $('regCodeMeta').textContent = t('regCodeExpiredText');
          }
        }
      } else {
        hintVisible = false;
        cachedHint = undefined;
        renderHintUi();
        $('bindingStatusBadge').textContent = t('statusNotConnected');
        $('bindingStatusBadge').className = 'badge warn';
        $('bindingDetails').classList.add('hidden');
        $('regCodePendingBlock').classList.add('hidden');
        $('regCodeDoneBlock').classList.add('hidden');
      }
    }

    async function init() {
      const params = new URLSearchParams(window.location.search);
      if (params.get('error')) {
        showToast(params.get('error'), false);
      }
      try {
        const me = await api('/portal/api/me');
        renderState(me);
        if (me.authenticated) {
          await loadDriveLists();
        }
      } catch (e) {
        showToast(e.message, false);
      }
    }

    $('langViBtn').addEventListener('click', () => applyLanguage('vi', true));
    $('langEnBtn').addEventListener('click', () => applyLanguage('en', true));

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((tBtn) => tBtn.classList.remove('active'));
        btn.classList.add('active');
        const target = btn.dataset.tab;
        ['create', 'existing', 'manual'].forEach((name) => {
          $('tab-' + name).classList.toggle('hidden', name !== target);
        });
      });
    });

    $('refreshDriveBtn').addEventListener('click', loadDriveLists);

    $('createVaultBtn').addEventListener('click', async () => {
      const btn = $('createVaultBtn');
      btn.disabled = true;
      try {
        const folderId = $('existingFolderSelect').value || undefined;
        const folderName = folderId ? undefined : ($('newFolderName').value.trim() || undefined);
        const sheetName = $('newSheetName').value.trim() || 'Bitwarden_Vault';
        await api('/portal/api/drive/create-vault', {
          method: 'POST',
          body: JSON.stringify({ folderId, folderName, sheetName }),
        });
        showToast(t('toastCreateOk'));
        const me = await api('/portal/api/me');
        renderState(me);
        await loadDriveLists();
      } catch (e) {
        showToast(e.message, false);
      } finally {
        btn.disabled = false;
      }
    });

    async function connectSheetId(spreadsheetId) {
      if (!spreadsheetId) {
        showToast(t('toastMissingId'), false);
        return;
      }
      await api('/portal/api/drive/select-sheet', {
        method: 'POST',
        body: JSON.stringify({ spreadsheetId }),
      });
      showToast(t('toastConnectOk'));
      const me = await api('/portal/api/me');
      renderState(me);
    }

    $('selectExistingBtn').addEventListener('click', async () => {
      try {
        await connectSheetId($('existingSheetSelect').value);
      } catch (e) {
        showToast(e.message, false);
      }
    });

    $('selectManualBtn').addEventListener('click', async () => {
      try {
        await connectSheetId(extractSpreadsheetId($('manualSheetId').value));
      } catch (e) {
        showToast(e.message, false);
      }
    });

    $('disconnectBtn').addEventListener('click', async () => {
      if (!confirm(t('confirmDisconnect'))) return;
      try {
        await api('/portal/api/disconnect', { method: 'POST' });
        showToast(t('toastDisconnectOk'));
        renderState({
          authenticated: false,
          serverOAuthEnabled: currentState && currentState.serverOAuthEnabled,
          backupServerUrl: currentState && currentState.backupServerUrl,
        });
      } catch (e) {
        showToast(e.message, false);
      }
    });

    $('logoutBtn').addEventListener('click', async () => {
      await api('/portal/api/logout', { method: 'POST' });
      renderState({
        authenticated: false,
        serverOAuthEnabled: currentState && currentState.serverOAuthEnabled,
        backupServerUrl: currentState && currentState.backupServerUrl,
      });
    });

    $('copyRedirectBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('redirectUriText').textContent);
      showToast(t('toastCopyRedirect'));
    });
    $('copyBackupRedirectBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('backupRedirectUriText').textContent);
      showToast(t('toastCopyBackupRedirect'));
    });

    $('byoStartBtn').addEventListener('click', async () => {
      const btn = $('byoStartBtn');
      const clientId = $('byoClientId').value.trim();
      const clientSecret = $('byoClientSecret').value.trim();
      if (!clientId || !clientSecret) {
        showToast(t('toastMissingOAuth'), false);
        return;
      }
      btn.disabled = true;
      try {
        const res = await api('/portal/auth/google/start', {
          method: 'POST',
          body: JSON.stringify({ clientId, clientSecret }),
        });
        window.location.href = res.authUrl;
      } catch (e) {
        showToast(e.message, false);
        btn.disabled = false;
      }
    });

    $('copyUrlBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('serverUrlText').textContent);
      showToast(t('toastCopyUrl'));
    });
    $('copyBackupUrlBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('backupServerUrlText').textContent);
      showToast(t('toastCopyBackupUrl'));
    });
    $('copyEmailBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('bitwardenEmailText').textContent);
      showToast(t('toastCopyEmail'));
    });

    $('copyRegCodeBtn').addEventListener('click', () => {
      const code = currentState && currentState.registration && currentState.registration.code;
      if (!code) return;
      navigator.clipboard.writeText(code);
      showToast(t('toastCopyRegCode'));
    });

    $('regenRegCodeBtn').addEventListener('click', async () => {
      const btn = $('regenRegCodeBtn');
      btn.disabled = true;
      try {
        const res = await api('/portal/api/registration-code', { method: 'POST' });
        if (currentState) {
          currentState.registration = res.registration;
          renderState(currentState);
        } else {
          await init();
        }
        showToast(t('toastRegenRegCodeOk'));
      } catch (e) {
        showToast(e.message, false);
      } finally {
        btn.disabled = false;
      }
    });

    $('toggleHintBtn').addEventListener('click', async () => {
      if (hintVisible) {
        hintVisible = false;
        renderHintUi();
        return;
      }
      const btn = $('toggleHintBtn');
      btn.disabled = true;
      try {
        const res = await api('/portal/api/hint');
        cachedHint = res.hint || null;
        hintVisible = true;
        renderHintUi();
      } catch (e) {
        showToast(e.message, false);
      } finally {
        btn.disabled = false;
      }
    });

    applyLanguage(detectInitialLang(), false);
    init();
  </script>
</body>
</html>`;
}
