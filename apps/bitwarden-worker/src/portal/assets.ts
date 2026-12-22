export const PORTAL_CSS = `:root {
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
.header-actions {
  margin-top: 0;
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
.link-accent { color: #93c5fd; }
.muted-lead { color: var(--muted); margin-top: 6px; }
.muted-compact { color: var(--muted); margin-top: 4px; }
.break-all { word-break: break-all; }
.mt-14 { margin-top: 14px; }
.mt-12 { margin-top: 12px; }
.mt-18 { margin-top: 18px; }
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
.btn-sm {
  padding: 6px 12px;
  font-size: 12px;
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
input[type="checkbox"] {
  width: auto;
  flex-shrink: 0;
  margin-top: 2px;
}
.checkbox-inline {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  cursor: pointer;
}
.row {
  display: flex;
  gap: 10px;
  align-items: center;
  flex-wrap: wrap;
  margin-top: 14px;
}
.reg-actions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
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
.reg-code-value {
  font-size: 16px;
  font-weight: 700;
  letter-spacing: 1.5px;
  color: #93c5fd;
}
.reg-code-meta {
  color: var(--muted);
  font-size: 12px;
  margin: 6px 0 0;
}
.hint-text-muted { color: var(--muted); }
.hint-text-visible { color: var(--text); }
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
`;

export const PORTAL_JS = `'use strict';
const $ = (id) => document.getElementById(id);
const LANG_STORAGE_KEY = 'hugo_portal_lang';
let currentState = null;
let currentLang = 'en';
let hintVisible = false;
let cachedHint = undefined;
let csrfToken = null;
let kdfInFlight = false;
let portalActionBusy = false;

const ALLOWED_NOTICE_CODES = new Set([
  'oauth_denied',
  'oauth_missing_params',
  'oauth_browser_binding_missing',
  'oauth_state_invalid',
  'oauth_browser_mismatch',
  'oauth_state_used',
  'oauth_byo_missing',
  'oauth_exchange_failed',
  'oauth_email_unverified',
  'oauth_email_not_allowed',
  'oauth_sub_mismatch',
  'oauth_sub_bound_other_email',
  'oauth_missing_refresh_token',
  'oauth_rate_limited',
  'oauth_server_disabled',
  'oauth_legacy_sub_pending',
  'oauth_sheet_not_writable_preserved',
]);

function setActionButtonsDisabled(disabled) {
  [
    'createVaultBtn',
    'verifyOwnerSubBtn',
    'selectExistingBtn',
    'selectManualBtn',
    'disconnectBtn',
    'logoutBtn',
    'refreshDriveBtn',
    'pickerBtn',
  ].forEach((id) => {
    const el = $(id);
    if (el) el.disabled = disabled;
  });
}

function copyText(text, okMsg) {
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
    showToast(t('toastCopyErr'), false);
    return;
  }
  navigator.clipboard.writeText(text).then(
    () => showToast(okMsg, true),
    () => showToast(t('toastCopyErr'), false),
  );
}

// Safe static rich-text segments (no innerHTML anywhere)
const RICH_SEGMENTS = {
  en: {
    subtitleHtml: [
      { t: 'text', v: 'Open-Source Zero-Knowledge Vault • Stored in your own Google Drive • ' },
      { t: 'link', v: 'GitHub Source ↗', href: 'https://github.com/iDMA-dev/SheetWarden' },
    ],
    guestIntroHtml: [
      { t: 'text', v: 'Each user brings their ' },
      { t: 'strong', v: 'own Google OAuth Client ID & Secret' },
      { t: 'text', v: ' and chooses a ' },
      { t: 'strong', v: 'folder + Google Sheet on their own Google Drive' },
      { t: 'text', v: '. Your credentials are encrypted and strictly isolated per email (never shared with anyone else), with no 100-user limit and full Zero-Knowledge encryption inside official Bitwarden clients.' },
    ],
    step1DescHtml: [
      { t: 'text', v: 'Get a free Client ID & Secret in Google Cloud Console with minimal ' },
      { t: 'code', v: 'drive.file' },
      { t: 'text', v: ' scope.' },
    ],
    guideLi1Html: [
      { t: 'text', v: 'Open ' },
      { t: 'link', v: 'Google Cloud Console', href: 'https://console.cloud.google.com/' },
      { t: 'text', v: ' → create a new Project (free).' },
    ],
    guideLi2Html: [
      { t: 'text', v: 'Go to ' },
      { t: 'strong', v: 'APIs & Services → Library' },
      { t: 'text', v: ' → enable both ' },
      { t: 'strong', v: 'Google Drive API' },
      { t: 'text', v: ' and ' },
      { t: 'strong', v: 'Google Sheets API' },
      { t: 'text', v: '.' },
    ],
    guideLi3Html: [
      { t: 'text', v: 'Open ' },
      { t: 'strong', v: 'Google Auth Platform' },
      { t: 'text', v: ' (or ' },
      { t: 'strong', v: 'OAuth consent screen' },
      { t: 'text', v: ') → choose ' },
      { t: 'strong', v: 'External' },
      { t: 'text', v: ' → add scopes ' },
      { t: 'code', v: 'openid' },
      { t: 'text', v: ', ' },
      { t: 'code', v: 'email' },
      { t: 'text', v: ', ' },
      { t: 'code', v: 'https://www.googleapis.com/auth/drive.file' },
      { t: 'text', v: ' → add your Gmail to ' },
      { t: 'strong', v: 'Audience → Test users' },
      { t: 'text', v: ' (no Google app verification needed).' },
    ],
    guideLi4Html: [
      { t: 'text', v: 'Open ' },
      { t: 'strong', v: 'Clients / Credentials → Create OAuth client ID' },
      { t: 'text', v: ' (' },
      { t: 'strong', v: 'Web application' },
      { t: 'text', v: ') → add both the ' },
      { t: 'strong', v: 'Authorized Redirect URI' },
      { t: 'text', v: ' and ' },
      { t: 'strong', v: 'Backup Redirect URI' },
      { t: 'text', v: ' shown above → paste your ' },
      { t: 'strong', v: 'Client ID' },
      { t: 'text', v: ' and ' },
      { t: 'strong', v: 'Client Secret' },
      { t: 'text', v: ' below.' },
    ],
    bwCardIntroHtml: [
      { t: 'text', v: 'Open ' },
      { t: 'strong', v: 'Bitwarden Extension' },
      { t: 'text', v: ' (Chrome/Edge/Firefox), ' },
      { t: 'strong', v: 'Bitwarden Desktop' },
      { t: 'text', v: ' (Windows/macOS), or ' },
      { t: 'strong', v: 'Bitwarden Mobile' },
      { t: 'text', v: ' (iOS/Android):' },
    ],
    regCodeLabelHtml: [
      { t: 'text', v: 'Registration Code (5 min) — Copy & paste this code into the ' },
      { t: 'strong', v: 'Name' },
      { t: 'text', v: ' field when clicking ' },
      { t: 'strong', v: 'Create account' },
      { t: 'text', v: ' in Bitwarden (automatically removed after registration; use Master password hint normally for your own hint).' },
    ],
  },
  vi: {
    subtitleHtml: [
      { t: 'text', v: 'Open-Source Zero-Knowledge Vault • Dữ liệu lưu trên Google Drive của chính bạn • ' },
      { t: 'link', v: 'GitHub Source ↗', href: 'https://github.com/iDMA-dev/SheetWarden' },
    ],
    guestIntroHtml: [
      { t: 'text', v: 'Mỗi người dùng tự dùng ' },
      { t: 'strong', v: 'Google OAuth Client ID & Secret riêng' },
      { t: 'text', v: ' và chọn ' },
      { t: 'strong', v: 'thư mục + file Google Sheet trên Drive của chính mình' },
      { t: 'text', v: '. Khóa của bạn được mã hóa tách biệt theo từng email (không chia sẻ cho người khác), không giới hạn 100 người dùng, và mọi mật khẩu đều được mã hóa Zero-Knowledge ngay trên app Bitwarden.' },
    ],
    step1DescHtml: [
      { t: 'text', v: 'Lấy Client ID & Secret miễn phí trên Google Cloud Console với quyền tối thiểu ' },
      { t: 'code', v: 'drive.file' },
      { t: 'text', v: '.' },
    ],
    guideLi1Html: [
      { t: 'text', v: 'Mở ' },
      { t: 'link', v: 'Google Cloud Console', href: 'https://console.cloud.google.com/' },
      { t: 'text', v: ' → tạo 1 Project mới (miễn phí).' },
    ],
    guideLi2Html: [
      { t: 'text', v: 'Vào ' },
      { t: 'strong', v: 'APIs & Services → Library' },
      { t: 'text', v: ' → bật cả ' },
      { t: 'strong', v: 'Google Drive API' },
      { t: 'text', v: ' và ' },
      { t: 'strong', v: 'Google Sheets API' },
      { t: 'text', v: '.' },
    ],
    guideLi3Html: [
      { t: 'text', v: 'Vào ' },
      { t: 'strong', v: 'Google Auth Platform' },
      { t: 'text', v: ' (hoặc ' },
      { t: 'strong', v: 'OAuth consent screen' },
      { t: 'text', v: ') → chọn ' },
      { t: 'strong', v: 'External' },
      { t: 'text', v: ' → thêm đúng 3 scope ' },
      { t: 'code', v: 'openid' },
      { t: 'text', v: ', ' },
      { t: 'code', v: 'email' },
      { t: 'text', v: ', ' },
      { t: 'code', v: 'https://www.googleapis.com/auth/drive.file' },
      { t: 'text', v: ' → thêm Gmail của bạn vào ' },
      { t: 'strong', v: 'Audience → Test users' },
      { t: 'text', v: ' (không cần xin Google duyệt App).' },
    ],
    guideLi4Html: [
      { t: 'text', v: 'Vào ' },
      { t: 'strong', v: 'Clients / Credentials → Create OAuth client ID' },
      { t: 'text', v: ' (loại ' },
      { t: 'strong', v: 'Web application' },
      { t: 'text', v: ') → dán cả ' },
      { t: 'strong', v: 'Authorized Redirect URI' },
      { t: 'text', v: ' và ' },
      { t: 'strong', v: 'Backup Redirect URI' },
      { t: 'text', v: ' ở trên vào → copy ' },
      { t: 'strong', v: 'Client ID' },
      { t: 'text', v: ' và ' },
      { t: 'strong', v: 'Client Secret' },
      { t: 'text', v: ' xuống bên dưới.' },
    ],
    bwCardIntroHtml: [
      { t: 'text', v: 'Mở ' },
      { t: 'strong', v: 'Bitwarden Extension' },
      { t: 'text', v: ' (Chrome/Edge/Firefox), ' },
      { t: 'strong', v: 'Bitwarden Desktop' },
      { t: 'text', v: ' (Windows/macOS) hoặc ' },
      { t: 'strong', v: 'Bitwarden Mobile' },
      { t: 'text', v: ' (iOS/Android):' },
    ],
    regCodeLabelHtml: [
      { t: 'text', v: 'Mã đăng ký (5 phút) — Sao chép và dán mã này vào ô ' },
      { t: 'strong', v: 'Name (Tên)' },
      { t: 'text', v: ' khi bấm ' },
      { t: 'strong', v: 'Create account (Tạo tài khoản)' },
      { t: 'text', v: ' trên Bitwarden (hệ thống tự xóa mã sau khi đăng ký xong; ô gợi ý mật khẩu vẫn điền như bình thường).' },
    ],
  },
};

const I18N = {
  vi: {
    logoutBtn: 'Đăng xuất Portal',
    guestHeading: '🔐 Kết nối Google Drive với OAuth App của chính bạn',
    step1Title: 'Bước 1: Tạo OAuth Client riêng',
    step2Title: 'Bước 2: Chọn thư mục & Sheet',
    step2Desc: 'Tạo mới thư mục + Google Sheet hoặc chọn file Sheet có sẵn trên Drive của bạn.',
    step3Title: 'Bước 3: Mở App Bitwarden',
    step3Desc: 'Dán Server URL vào Extension Chrome, Desktop Win/Mac hoặc Mobile để dùng ngay.',
    redirectUriLabel: 'Authorized Redirect URI (dán URL này vào Google Cloud Console của bạn)',
    backupRedirectUriLabel: 'Backup Redirect URI (thêm thêm để dự phòng khi dùng Server dự phòng)',
    copyBtn: 'Copy',
    guideSummary: '📖 Hướng dẫn nhanh 1 phút lấy Google OAuth Client ID & Secret của riêng bạn',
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
    serverUrlLabel: 'Server URL (Chọn "Self-hosted" ở màn hình đăng nhập và dán URL này)',
    backupServerUrlLabel: 'Backup Server URL (dùng khi Server chính gặp sự cố)',
    bwEmailLabel: 'Email dùng để Tạo tài khoản / Đăng nhập trên Bitwarden',
    oauthOwnBadge: 'OAuth riêng của bạn',
    oauthServerBadge: 'Server OAuth',
    toastDriveErr: 'Không tải được danh sách Drive: ',
    toastCreateOk: 'Đã tạo và cấu hình Google Sheet thành công!',
    toastMissingId: 'Vui lòng chọn hoặc nhập Spreadsheet ID.',
    toastConnectOk: 'Đã kết nối Google Sheet thành công!',
    confirmDisconnect: 'Ngắt kết nối Google Sheet khỏi server này? Toàn bộ phiên Bitwarden đang hoạt động sẽ bị thu hồi. (File trên Google Drive của bạn vẫn giữ nguyên)',
    toastDisconnectOk: 'Đã ngắt kết nối và xóa token khỏi server.',
    toastCopyRedirect: 'Đã copy Authorized Redirect URI!',
    toastCopyBackupRedirect: 'Đã copy Backup Redirect URI!',
    toastMissingOAuth: 'Vui lòng nhập đầy đủ Google OAuth Client ID và Client Secret.',
    toastCopyUrl: 'Đã copy Server URL!',
    toastCopyBackupUrl: 'Đã copy Backup Server URL!',
    toastCopyEmail: 'Đã copy Email!',
    toastCopyErr: 'Không thể sao chép tự động. Vui lòng bôi đen và copy thủ công.',
    toastKdfComputing: 'Đang tính toán khóa bảo mật trên thiết bị...',
    toastKdfBusy: 'Đang xử lý tác vụ xác thực khác. Vui lòng đợi vài giây.',
    toastKdfOom: 'Thiết bị không đủ bộ nhớ để chạy Argon2id theo cấu hình vault này.',
    notice_oauth_denied: 'Bạn đã hủy hoặc từ chối cấp quyền Google OAuth.',
    notice_oauth_missing_params: 'Thiếu tham số code hoặc state từ Google OAuth.',
    notice_oauth_browser_binding_missing: 'Thiếu cookie xác thực trình duyệt OAuth hoặc phiên đã hết hạn.',
    notice_oauth_state_invalid: 'OAuth state không hợp lệ hoặc đã hết hạn.',
    notice_oauth_browser_mismatch: 'OAuth state không khớp với trình duyệt đã khởi tạo.',
    notice_oauth_state_used: 'OAuth state này đã được sử dụng.',
    notice_oauth_byo_missing: 'Thiếu thông tin BYO OAuth Client trong phiên đăng nhập.',
    notice_oauth_exchange_failed: 'Không thể đổi mã xác thực với Google OAuth. Vui lòng kiểm tra lại Client ID/Secret.',
    notice_oauth_email_unverified: 'Tài khoản Google của bạn chưa xác minh địa chỉ email.',
    notice_oauth_email_not_allowed: 'Email này không nằm trong danh sách được phép truy cập server.',
    notice_oauth_sub_mismatch: 'Định danh tài khoản Google (sub) không khớp với chủ sở hữu đã đăng ký của email này.',
    notice_oauth_sub_bound_other_email: 'Tài khoản Google này đã được liên kết với một email khác.',
    notice_oauth_missing_refresh_token: 'Google không cấp refresh_token. Hãy thu hồi quyền ứng dụng trong Google Account rồi đăng nhập lại.',
    notice_oauth_rate_limited: 'Quá nhiều lượt đăng nhập OAuth. Vui lòng thử lại sau.',
    notice_oauth_server_disabled: 'Server chưa bật OAuth dùng chung — vui lòng nhập Google OAuth Client ID & Secret riêng của bạn.',
    notice_oauth_legacy_sub_pending: 'Cần xác minh Master Password trên Portal để khóa định danh Google (sub) và áp dụng thông tin OAuth mới.',
    notice_oauth_sheet_not_writable_preserved: 'OAuth app mới không có quyền ghi vào Google Sheet hiện tại (drive.file). Kết nối vault cũ vẫn được giữ nguyên.',
    regenRegCodeBtn: 'Tạo mã đăng ký mới (5 phút)',
    regCodeDoneText: '✓ Tài khoản Bitwarden đã tạo — đã khóa đăng ký mới cho email này.',
    portalHintLabel: 'Gợi ý Master Password (chỉ xem được sau khi đăng nhập Google — không gửi email hay lộ công khai)',
    portalHintHidden: 'Đang ẩn',
    portalHintEmpty: 'Tài khoản này chưa lưu gợi ý Master Password.',
    showHintBtn: 'Xem gợi ý đã lưu',
    hideHintBtn: 'Ẩn gợi ý',
    regCodeExpiredText: 'Mã đăng ký đã hết hạn hoặc đang khóa. Bấm "Tạo mã đăng ký mới (5 phút)" trước khi bấm Create account trên Bitwarden.',
    regCodeValidUntilPrefix: 'Hiệu lực 5 phút — dán vào ô Name trên Bitwarden (hết hạn lúc ',
    toastCopyRegCode: 'Đã copy Mã đăng ký!',
    toastRegenRegCodeOk: 'Đã tạo mã đăng ký mới có hiệu lực trong 5 phút!',
    regCodeEmpty: 'Đang khóa',
    rebindPwLabel: 'Xác thực chủ tài khoản (bắt buộc khi đổi Sheet, đổi OAuth app hoặc khóa Google ID)',
    rebindPwPlaceholder: 'Nhập Master Password Bitwarden (được băm tại trình duyệt, không gửi bản rõ)',
    rebindHashLabel: 'Master Password Hash (dành cho tài khoản dùng Argon2id)',
    rebindHashPlaceholder: 'Dán masterPasswordHash hoặc tạm chuyển KDF sang PBKDF2',
    confirmNewVaultLabel: 'Xác nhận chuyển tài khoản đã đăng ký sang một Google Sheet mới trống (mọi phiên đăng nhập hiện tại sẽ bị thu hồi).',
    verifyOwnerSubBtn: 'Xác minh chủ tài khoản & Khóa Google ID',
    toastOwnerVerifyOk: 'Đã xác minh chủ tài khoản và khóa định danh Google (sub).',
    toastOwnerVerifyKeepOAuth: 'Đã khóa định danh Google (sub), nhưng OAuth mới chưa mở được Sheet hiện tại nên vẫn giữ kết nối OAuth cũ.',
    toastMissingRebindPw: 'Vui lòng nhập Master Password ở mục Xác thực chủ tài khoản.',
    toastMissingRebindConfirm: 'Vui lòng tick xác nhận chuyển sang Google Sheet mới.',
    toastArgonRebindNote: 'Tài khoản của bạn đang dùng KDF Argon2id. Vui lòng dán masterPasswordHash vào ô tương ứng để xác thực.',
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
    logoutBtn: 'Sign Out Portal',
    guestHeading: '🔐 Connect Your Google Drive with Your Own OAuth App',
    step1Title: 'Step 1: Create Your OAuth Client',
    step2Title: 'Step 2: Pick Folder & Sheet',
    step2Desc: 'Create a new folder + Google Sheet or select an existing Sheet on your Drive.',
    step3Title: 'Step 3: Open Bitwarden App',
    step3Desc: 'Paste the Server URL into Chrome Extension, Desktop (Win/Mac), or Mobile apps.',
    redirectUriLabel: 'Authorized Redirect URI (paste into your Google Cloud Console)',
    backupRedirectUriLabel: 'Backup Redirect URI (also add this for automatic backup server login)',
    copyBtn: 'Copy',
    guideSummary: '📖 Quick 1-Minute Guide to Get Your Own Google OAuth Client ID & Secret',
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
    serverUrlLabel: 'Server URL (Choose "Self-hosted" on the login screen and paste this URL)',
    backupServerUrlLabel: 'Backup Server URL (use if the primary domain is unreachable)',
    bwEmailLabel: 'Email for Bitwarden Account Registration / Login',
    oauthOwnBadge: 'Own Google OAuth',
    oauthServerBadge: 'Server OAuth',
    toastDriveErr: 'Failed to load Drive list: ',
    toastCreateOk: 'Google Sheet created and configured successfully!',
    toastMissingId: 'Please select or enter a Spreadsheet ID.',
    toastConnectOk: 'Connected Google Sheet successfully!',
    confirmDisconnect: 'Disconnect Google Sheet from this server? Active Bitwarden sessions will be revoked. (Your file on Google Drive will stay untouched)',
    toastDisconnectOk: 'Disconnected and wiped tokens from this server.',
    toastCopyRedirect: 'Copied Authorized Redirect URI!',
    toastCopyBackupRedirect: 'Copied Backup Redirect URI!',
    toastMissingOAuth: 'Please enter both Google OAuth Client ID and Client Secret.',
    toastCopyUrl: 'Copied Server URL!',
    toastCopyBackupUrl: 'Copied Backup Server URL!',
    toastCopyEmail: 'Copied Email!',
    toastCopyErr: 'Clipboard copy failed. Please select and copy manually.',
    toastKdfComputing: 'Computing encryption key locally on your device...',
    toastKdfBusy: 'Another verification task is already running. Please wait.',
    toastKdfOom: 'This device does not have enough memory to run the vault Argon2id parameters.',
    notice_oauth_denied: 'Google OAuth authorization was canceled or denied.',
    notice_oauth_missing_params: 'Missing OAuth code or state parameters.',
    notice_oauth_browser_binding_missing: 'OAuth browser binding cookie is missing or expired.',
    notice_oauth_state_invalid: 'OAuth state is invalid or expired.',
    notice_oauth_browser_mismatch: 'OAuth state does not match the initiating browser.',
    notice_oauth_state_used: 'OAuth state has already been used.',
    notice_oauth_byo_missing: 'Missing BYO OAuth client metadata in state.',
    notice_oauth_exchange_failed: 'Google OAuth token exchange failed. Please check your Client ID/Secret.',
    notice_oauth_email_unverified: 'Your Google account email is not verified.',
    notice_oauth_email_not_allowed: 'This email is not permitted to access this server.',
    notice_oauth_sub_mismatch: 'Google account identity (sub) does not match the registered owner of this email.',
    notice_oauth_sub_bound_other_email: 'This Google account is already linked to a different email binding.',
    notice_oauth_missing_refresh_token: 'Google did not issue a refresh_token. Revoke the app in your Google Account and sign in again.',
    notice_oauth_rate_limited: 'Too many OAuth attempts. Try again later.',
    notice_oauth_server_disabled: 'Shared Server OAuth is disabled — please enter your own Google OAuth Client ID & Secret below.',
    notice_oauth_legacy_sub_pending: 'Owner password verification is required on the Portal to bind your Google account identity (sub) and apply the reconnected OAuth credentials.',
    notice_oauth_sheet_not_writable_preserved: 'The reconnected Google OAuth app cannot write to your active Google Sheet under drive.file. Your previous vault connection was preserved.',
    regenRegCodeBtn: 'Generate New Code (5 min)',
    regCodeDoneText: '✓ Bitwarden account registered — new signups for this email are permanently locked.',
    portalHintLabel: 'Master Password Hint (protected by your Google login — never emailed or public)',
    portalHintHidden: 'Hidden',
    portalHintEmpty: 'No Master Password Hint was saved for this account.',
    showHintBtn: 'Show Saved Hint',
    hideHintBtn: 'Hide Hint',
    regCodeExpiredText: 'Registration code expired or locked. Click "Generate New Code (5 min)" before clicking Create account in Bitwarden.',
    regCodeValidUntilPrefix: 'Valid for 5 minutes — paste into the Name field in Bitwarden (expires at ',
    toastCopyRegCode: 'Copied Registration Code!',
    toastRegenRegCodeOk: 'Generated a new 5-minute registration code!',
    regCodeEmpty: 'Locked',
    rebindPwLabel: 'Owner Verification (required to switch Sheet, switch OAuth client, or lock Google Identity)',
    rebindPwPlaceholder: 'Enter your Bitwarden Master Password (hashed locally in browser)',
    rebindHashLabel: 'Argon2id Master Password Hash (for Argon2id accounts)',
    rebindHashPlaceholder: 'Paste masterPasswordHash or switch KDF to PBKDF2 temporarily',
    confirmNewVaultLabel: 'Confirm switching my registered account to a brand-new empty Sheet (active sessions will be revoked).',
    verifyOwnerSubBtn: 'Verify Owner & Lock Google Identity',
    toastOwnerVerifyOk: 'Verified owner and locked Google account identity (sub).',
    toastOwnerVerifyKeepOAuth: 'Locked Google identity (sub), but kept your previous OAuth connection because the new OAuth app cannot access the current Sheet.',
    toastMissingRebindPw: 'Please enter your Master Password under Owner Verification.',
    toastMissingRebindConfirm: 'Please tick the confirmation checkbox to switch to a brand-new Sheet.',
    toastArgonRebindNote: 'Your account uses Argon2id KDF. Please paste your masterPasswordHash in the Argon2id field to verify ownership.',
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

function renderRichSegments(el, segments) {
  el.replaceChildren();
  for (const seg of segments) {
    if (seg.t === 'text') {
      el.appendChild(document.createTextNode(seg.v));
    } else if (seg.t === 'strong') {
      const s = document.createElement('strong');
      s.textContent = seg.v;
      el.appendChild(s);
    } else if (seg.t === 'code') {
      const c = document.createElement('code');
      c.textContent = seg.v;
      el.appendChild(c);
    } else if (seg.t === 'link') {
      const a = document.createElement('a');
      a.href = seg.href;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.className = 'link-accent';
      a.textContent = seg.v;
      el.appendChild(a);
    }
  }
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
  const segMap = RICH_SEGMENTS[currentLang] || RICH_SEGMENTS.en;
  document.querySelectorAll('[data-i18n-rich]').forEach((el) => {
    const segments = segMap[el.dataset.i18nRich];
    if (segments) renderRichSegments(el, segments);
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
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (csrfToken && opts.method && opts.method.toUpperCase() !== 'GET') {
    headers['X-Portal-CSRF'] = csrfToken;
  }
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...opts,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || data.message || ('HTTP ' + res.status));
  return data;
}

function resetSelectOptions(selectEl, defaultText) {
  selectEl.replaceChildren();
  const opt = document.createElement('option');
  opt.value = '';
  opt.textContent = defaultText;
  selectEl.appendChild(opt);
}

async function loadDriveLists() {
  try {
    const [fRes, sRes] = await Promise.all([
      api('/portal/api/drive/folders'),
      api('/portal/api/drive/sheets'),
    ]);
    const fSel = $('existingFolderSelect');
    resetSelectOptions(fSel, t('defaultFolderOpt'));
    for (const f of fRes.folders || []) {
      const opt = document.createElement('option');
      opt.value = f.id;
      opt.textContent = f.name;
      fSel.appendChild(opt);
    }

    const sSel = $('existingSheetSelect');
    resetSelectOptions(sSel, t('selectExistingSheetOpt'));
    for (const s of sRes.sheets || []) {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.name;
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
    hintEl.className = 'hint-text-muted';
    btnEl.textContent = t('showHintBtn');
    return;
  }
  if (cachedHint) {
    hintEl.textContent = cachedHint;
    hintEl.className = 'hint-text-visible';
  } else {
    hintEl.textContent = t('portalHintEmpty');
    hintEl.className = 'hint-text-muted';
  }
  btnEl.textContent = t('hideHintBtn');
}

function renderState(me) {
  currentState = me;
  csrfToken = me.csrfToken || null;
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
    $('rebindVerifyBlock').classList.add('hidden');
    $('rebindArgonFallback').classList.add('hidden');
    $('legacySubVerifyRow').classList.add('hidden');
    $('confirmNewVaultRow').classList.add('hidden');
    $('rebindMasterPassword').value = '';
    $('rebindPasswordHash').value = '';
    $('confirmNewVaultCheckbox').checked = false;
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
      const pendingSub = Boolean(me.needsSubVerification);
      $('regCodePendingBlock').classList.add('hidden');
      $('regCodeDoneBlock').classList.remove('hidden');
      $('rebindVerifyBlock').classList.remove('hidden');
      $('confirmNewVaultRow').classList.remove('hidden');
      $('legacySubVerifyRow').classList.toggle('hidden', !pendingSub);
      $('toggleHintBtn').disabled = pendingSub;
      $('disconnectBtn').disabled = pendingSub;
      $('createVaultBtn').disabled = pendingSub;
      $('selectExistingBtn').disabled = pendingSub;
      $('selectManualBtn').disabled = pendingSub;
      $('pickerBtn').disabled = pendingSub;
      renderHintUi();
    } else {
      hintVisible = false;
      cachedHint = undefined;
      renderHintUi();
      $('toggleHintBtn').disabled = false;
      $('disconnectBtn').disabled = false;
      $('createVaultBtn').disabled = false;
      $('selectExistingBtn').disabled = false;
      $('selectManualBtn').disabled = false;
      $('pickerBtn').disabled = false;
      $('rebindVerifyBlock').classList.add('hidden');
      $('rebindArgonFallback').classList.add('hidden');
      $('legacySubVerifyRow').classList.add('hidden');
      $('confirmNewVaultRow').classList.add('hidden');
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
    $('toggleHintBtn').disabled = false;
    $('disconnectBtn').disabled = false;
    $('createVaultBtn').disabled = false;
    $('selectExistingBtn').disabled = false;
    $('selectManualBtn').disabled = false;
    $('pickerBtn').disabled = false;
    $('rebindVerifyBlock').classList.toggle('hidden', !me.disconnectedVault);
    $('rebindArgonFallback').classList.add('hidden');
    $('legacySubVerifyRow').classList.add('hidden');
    $('confirmNewVaultRow').classList.toggle('hidden', !me.disconnectedVault);
    $('bindingStatusBadge').textContent = t('statusNotConnected');
    $('bindingStatusBadge').className = 'badge warn';
    $('bindingDetails').classList.add('hidden');
    $('regCodePendingBlock').classList.add('hidden');
    $('regCodeDoneBlock').classList.add('hidden');
  }
}

async function init() {
  const params = new URLSearchParams(window.location.search);
  const errorCode = params.get('error_code');
  const warningCode = params.get('warning_code');
  if (errorCode && ALLOWED_NOTICE_CODES.has(errorCode)) {
    showToast(t('notice_' + errorCode), false);
  } else if (warningCode && ALLOWED_NOTICE_CODES.has(warningCode)) {
    showToast(t('notice_' + warningCode), false);
  }
  try {
    const me = await api('/portal/api/me');
    renderState(me);
    if (me.authenticated && !me.needsSubVerification) {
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

$('refreshDriveBtn').addEventListener('click', async () => {
  if (portalActionBusy) return;
  const btn = $('refreshDriveBtn');
  btn.disabled = true;
  try {
    await loadDriveLists();
  } finally {
    btn.disabled = false;
  }
});

async function deriveBitwardenHashOffThread(masterPassword, email, params) {
  if (typeof Worker !== 'function') {
    const deriveHelper = typeof globalThis.__sheetwardenDeriveBitwardenHash === 'function'
      ? globalThis.__sheetwardenDeriveBitwardenHash
      : null;
    if (deriveHelper) {
      return deriveHelper(masterPassword, email, params);
    }
    return deriveBitwardenPbkdf2Hash(masterPassword, email, params.kdfIterations);
  }
  return new Promise((resolve, reject) => {
    let worker;
    try {
      worker = new Worker('/portal/assets/kdf.js');
    } catch {
      const deriveHelper = typeof globalThis.__sheetwardenDeriveBitwardenHash === 'function'
        ? globalThis.__sheetwardenDeriveBitwardenHash
        : null;
      if (deriveHelper) {
        deriveHelper(masterPassword, email, params).then(resolve, reject);
      } else {
        deriveBitwardenPbkdf2Hash(masterPassword, email, params.kdfIterations).then(resolve, reject);
      }
      return;
    }
    const reqId = 1;
    const cleanup = () => {
      try { worker.terminate(); } catch {}
    };
    worker.onmessage = (ev) => {
      cleanup();
      const data = ev && ev.data ? ev.data : {};
      if (data.error) {
        reject(
          /memory|RangeError|allocation|OOM/i.test(String(data.error))
            ? new Error(t('toastKdfOom'))
            : new Error(String(data.error)),
        );
        return;
      }
      resolve(data.hash);
    };
    worker.onerror = () => {
      cleanup();
      reject(new Error(t('toastKdfOom')));
    };
    try {
      worker.postMessage({ id: reqId, masterPassword, email, params });
    } catch (err) {
      cleanup();
      reject(err instanceof RangeError ? new Error(t('toastKdfOom')) : err);
    }
  });
}

async function deriveBitwardenPbkdf2Hash(masterPassword, email, iterations) {
  const enc = new TextEncoder();
  const pwKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(masterPassword),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const masterKeyBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(email.trim().toLowerCase()),
      iterations,
      hash: 'SHA-256',
    },
    pwKey,
    256,
  );
  const wrappedKey = await crypto.subtle.importKey(
    'raw',
    masterKeyBits,
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const hashBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(masterPassword),
      iterations: 1,
      hash: 'SHA-256',
    },
    wrappedKey,
    256,
  );
  const bytes = new Uint8Array(hashBits);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

async function resolveRebindMasterPasswordHash() {
  const needsVerify = Boolean(
    currentState &&
      ((currentState.registration && currentState.registration.registered) ||
        currentState.disconnectedVault),
  );
  if (!needsVerify) {
    return undefined;
  }
  if (kdfInFlight) {
    throw new Error(t('toastKdfBusy'));
  }
  const kdfResp = await api('/portal/api/owner/kdf');
  const kdfType = kdfResp && kdfResp.kdfSettings ? kdfResp.kdfSettings.kdfType : kdfResp.kdf;
  const iterations = kdfResp && kdfResp.kdfSettings ? kdfResp.kdfSettings.iterations : kdfResp.kdfIterations;
  const memory = kdfResp && kdfResp.kdfSettings ? kdfResp.kdfSettings.memory : kdfResp.kdfMemory;
  const parallelism = kdfResp && kdfResp.kdfSettings ? kdfResp.kdfSettings.parallelism : kdfResp.kdfParallelism;
  const pw = $('rebindMasterPassword').value;

  if (kdfType === 1) {
    if (pw) {
      $('rebindArgonFallback').classList.add('hidden');
      showToast(t('toastKdfComputing'), true);
      kdfInFlight = true;
      try {
        return await deriveBitwardenHashOffThread(pw, currentState.email, {
          kdf: 1,
          kdfIterations: iterations,
          kdfMemory: memory,
          kdfParallelism: parallelism,
        });
      } finally {
        kdfInFlight = false;
      }
    }
    $('rebindArgonFallback').classList.remove('hidden');
    const providedHash = $('rebindPasswordHash').value.trim();
    if (!providedHash) {
      throw new Error(t('toastArgonRebindNote'));
    }
    return providedHash;
  }

  $('rebindArgonFallback').classList.add('hidden');
  if (!pw) {
    throw new Error(t('toastMissingRebindPw'));
  }
  showToast(t('toastKdfComputing'), true);
  kdfInFlight = true;
  try {
    return await deriveBitwardenHashOffThread(pw, currentState.email, {
      kdf: 0,
      kdfIterations: iterations,
    });
  } finally {
    kdfInFlight = false;
  }
}

$('createVaultBtn').addEventListener('click', async () => {
  if (portalActionBusy) return;
  portalActionBusy = true;
  setActionButtonsDisabled(true);
  try {
    const needsRebindVerify = Boolean(
      currentState &&
        ((currentState.registration && currentState.registration.registered) ||
          currentState.disconnectedVault),
    );
    let confirmNewVault = false;
    let masterPasswordHash;
    if (needsRebindVerify) {
      if (!$('confirmNewVaultCheckbox').checked) {
        throw new Error(t('toastMissingRebindConfirm'));
      }
      confirmNewVault = true;
      masterPasswordHash = await resolveRebindMasterPasswordHash();
    }
    const folderId = $('existingFolderSelect').value || undefined;
    const folderName = folderId ? undefined : ($('newFolderName').value.trim() || undefined);
    const sheetName = $('newSheetName').value.trim() || 'Bitwarden_Vault';
    await api('/portal/api/drive/create-vault', {
      method: 'POST',
      body: JSON.stringify({
        folderId,
        folderName,
        sheetName,
        confirmNewVault: confirmNewVault || undefined,
        masterPasswordHash,
      }),
    });
    showToast(t('toastCreateOk'));
    const me = await api('/portal/api/me');
    renderState(me);
    await loadDriveLists();
  } catch (e) {
    showToast(e.message, false);
  } finally {
    portalActionBusy = false;
    setActionButtonsDisabled(false);
    $('rebindMasterPassword').value = '';
    $('rebindPasswordHash').value = '';
    $('confirmNewVaultCheckbox').checked = false;
    if (currentState) renderState(currentState);
  }
});

$('verifyOwnerSubBtn').addEventListener('click', async () => {
  if (portalActionBusy) return;
  portalActionBusy = true;
  setActionButtonsDisabled(true);
  try {
    const masterPasswordHash = await resolveRebindMasterPasswordHash();
    const res = await api('/portal/api/owner/verify', {
      method: 'POST',
      body: JSON.stringify({ masterPasswordHash }),
    });
    showToast(
      res.oauthUpdated ? t('toastOwnerVerifyOk') : t('toastOwnerVerifyKeepOAuth'),
      Boolean(res.oauthUpdated),
    );
    const me = await api('/portal/api/me');
    renderState(me);
    if (me.authenticated && !me.needsSubVerification) {
      await loadDriveLists();
    }
  } catch (e) {
    showToast(e.message, false);
  } finally {
    portalActionBusy = false;
    setActionButtonsDisabled(false);
    $('rebindMasterPassword').value = '';
    $('rebindPasswordHash').value = '';
    if (currentState) renderState(currentState);
  }
});

async function connectSheetId(spreadsheetId) {
  if (portalActionBusy) return;
  if (!spreadsheetId) {
    showToast(t('toastMissingId'), false);
    return;
  }
  portalActionBusy = true;
  setActionButtonsDisabled(true);
  try {
    const isRegistered = Boolean(currentState && currentState.registration && currentState.registration.registered);
    const currentSheetId = currentState && currentState.binding ? currentState.binding.spreadsheetId : null;
    const needsOwnerVerify =
      Boolean(currentState && currentState.disconnectedVault) ||
      (isRegistered &&
        (spreadsheetId !== currentSheetId || Boolean(currentState && currentState.oauthClientMismatch)));
    const masterPasswordHash = needsOwnerVerify
      ? await resolveRebindMasterPasswordHash()
      : undefined;
    await api('/portal/api/drive/select-sheet', {
      method: 'POST',
      body: JSON.stringify({ spreadsheetId, masterPasswordHash }),
    });
    showToast(t('toastConnectOk'));
    const me = await api('/portal/api/me');
    renderState(me);
  } finally {
    portalActionBusy = false;
    setActionButtonsDisabled(false);
    $('rebindMasterPassword').value = '';
    $('rebindPasswordHash').value = '';
    if (currentState) renderState(currentState);
  }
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
  if (portalActionBusy) return;
  if (!confirm(t('confirmDisconnect'))) return;
  portalActionBusy = true;
  setActionButtonsDisabled(true);
  try {
    await api('/portal/api/disconnect', {
      method: 'POST',
      body: JSON.stringify({ confirm: true }),
    });
    showToast(t('toastDisconnectOk'));
    renderState({
      authenticated: false,
      serverOAuthEnabled: currentState && currentState.serverOAuthEnabled,
      backupServerUrl: currentState && currentState.backupServerUrl,
    });
  } catch (e) {
    showToast(e.message, false);
  } finally {
    portalActionBusy = false;
    setActionButtonsDisabled(false);
    if (currentState) renderState(currentState);
  }
});

$('logoutBtn').addEventListener('click', async () => {
  if (portalActionBusy) return;
  portalActionBusy = true;
  setActionButtonsDisabled(true);
  try {
    await api('/portal/api/logout', { method: 'POST', body: '{}' });
    renderState({
      authenticated: false,
      serverOAuthEnabled: currentState && currentState.serverOAuthEnabled,
      backupServerUrl: currentState && currentState.backupServerUrl,
    });
  } catch (e) {
    showToast(e.message, false);
  } finally {
    portalActionBusy = false;
    setActionButtonsDisabled(false);
    if (currentState) renderState(currentState);
  }
});

$('copyRedirectBtn').addEventListener('click', () => {
  copyText($('redirectUriText').textContent, t('toastCopyRedirect'));
});
$('copyBackupRedirectBtn').addEventListener('click', () => {
  copyText($('backupRedirectUriText').textContent, t('toastCopyBackupRedirect'));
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
  copyText($('serverUrlText').textContent, t('toastCopyUrl'));
});
$('copyBackupUrlBtn').addEventListener('click', () => {
  copyText($('backupServerUrlText').textContent, t('toastCopyBackupUrl'));
});
$('copyEmailBtn').addEventListener('click', () => {
  copyText($('bitwardenEmailText').textContent, t('toastCopyEmail'));
});

$('copyRegCodeBtn').addEventListener('click', () => {
  const code = currentState && currentState.registration && currentState.registration.code;
  if (!code) return;
  copyText(code, t('toastCopyRegCode'));
});

$('regenRegCodeBtn').addEventListener('click', async () => {
  const btn = $('regenRegCodeBtn');
  btn.disabled = true;
  try {
    const res = await api('/portal/api/registration-code', { method: 'POST', body: '{}' });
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
`;
