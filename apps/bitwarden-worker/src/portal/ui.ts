export function renderPortalHtml(): string {
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SheetWarden — BYO Google Sheet Vault (Bitwarden-Compatible)</title>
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
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="brand">
        <div class="logo">S</div>
        <div>
          <h1>SheetWarden — BYO Google Sheet Vault</h1>
          <p class="subtitle">
            Open-Source Zero-Knowledge Vault • Dữ liệu lưu trên Google Drive của chính bạn •
            <a href="https://github.com/iDMA-dev/SheetWarden" target="_blank" rel="noopener" style="color:#93c5fd;">GitHub Source ↗</a>
          </p>
        </div>
      </div>
      <div id="headerActions" class="row hidden" style="margin-top:0">
        <span id="userBadge" class="badge"></span>
        <button class="btn btn-secondary" id="logoutBtn">Đăng xuất Portal</button>
      </div>
    </div>

    <div id="toast" class="toast"></div>

    <!-- Màn hình chưa đăng nhập Google -->
    <div id="guestView" class="card">
      <h2>🔐 Kết nối Google Drive của bạn</h2>
      <p style="color: var(--muted); margin-top: 6px;">
        Mỗi người dùng tự kết nối tài khoản Google và chọn <strong>thư mục + file Google Sheet riêng</strong> trên Drive của mình.
        Mọi mật khẩu được mã hóa bởi app Bitwarden ngay trên máy bạn — chủ server không thể đọc được dữ liệu của bạn.
      </p>

      <div class="grid">
        <div class="step-box">
          <strong>Bước 1: Kết nối Google Drive</strong>
          <p>Chỉ xin quyền <code>drive.file</code> (chỉ thấy file/thư mục do app tạo hoặc bạn chọn).</p>
        </div>
        <div class="step-box">
          <strong>Bước 2: Chọn thư mục &amp; Sheet</strong>
          <p>Tạo mới thư mục + Google Sheet hoặc chọn file Sheet có sẵn trên Drive của bạn.</p>
        </div>
        <div class="step-box">
          <strong>Bước 3: Mở App Bitwarden</strong>
          <p>Dán Server URL vào Extension Chrome, Desktop Win/Mac hoặc Mobile để dùng ngay.</p>
        </div>
      </div>

      <div class="row" style="margin-top: 22px;">
        <a href="/portal/auth/google" class="btn btn-primary">Đăng nhập bằng Google Drive</a>
      </div>
    </div>

    <!-- Màn hình đã đăng nhập -->
    <div id="authedView" class="hidden">
      <div class="card">
        <h2>
          📁 Trạng thái Google Sheet lưu trữ
          <span id="bindingStatusBadge" class="badge warn">Chưa chọn Sheet</span>
        </h2>
        <div id="bindingDetails" class="hidden">
          <div class="grid">
            <div class="step-box">
              <strong>Thư mục lưu</strong>
              <p id="boundFolderName">—</p>
            </div>
            <div class="step-box">
              <strong>File Google Sheet</strong>
              <p id="boundSheetName">—</p>
            </div>
            <div class="step-box">
              <strong>Spreadsheet ID</strong>
              <p id="boundSheetId" style="word-break:break-all;">—</p>
            </div>
          </div>
          <div class="row">
            <a id="openSheetLink" href="#" target="_blank" rel="noopener" class="btn btn-secondary">Mở Google Sheet ↗</a>
            <button id="disconnectBtn" class="btn btn-danger">Ngắt kết nối Google Sheet</button>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>⚙️ Chọn hoặc tạo Google Sheet lưu Vault</h2>
        <div class="tabs">
          <button class="tab active" data-tab="create">Tạo mới Thư mục &amp; Sheet</button>
          <button class="tab" data-tab="existing">Chọn Sheet có sẵn</button>
          <button class="tab" data-tab="manual">Nhập Spreadsheet ID</button>
        </div>

        <div id="tab-create">
          <label for="existingFolderSelect">Chọn thư mục cha có sẵn (hoặc tạo mới ở dưới)</label>
          <select id="existingFolderSelect">
            <option value="">-- Tạo thư mục mới / Lưu ở gốc Drive --</option>
          </select>

          <label for="newFolderName">Tên thư mục mới (nếu không chọn thư mục ở trên)</label>
          <input id="newFolderName" type="text" value="SheetWarden_Vault" placeholder="Ví dụ: SheetWarden_Vault" />

          <label for="newSheetName">Tên file Google Sheet</label>
          <input id="newSheetName" type="text" value="SheetWarden_Vault" placeholder="Ví dụ: SheetWarden_Vault" />

          <div class="row">
            <button id="createVaultBtn" class="btn btn-primary">Tạo Thư mục &amp; Khởi tạo Sheet</button>
            <button id="refreshDriveBtn" class="btn btn-secondary">Tải lại danh sách Drive</button>
          </div>
        </div>

        <div id="tab-existing" class="hidden">
          <label for="existingSheetSelect">Danh sách Google Sheet khả dụng</label>
          <select id="existingSheetSelect">
            <option value="">-- Đang tải... --</option>
          </select>
          <div class="row">
            <button id="selectExistingBtn" class="btn btn-primary">Kết nối Sheet đã chọn</button>
            <button id="pickerBtn" class="btn btn-secondary hidden">Mở Google Picker</button>
          </div>
        </div>

        <div id="tab-manual" class="hidden">
          <label for="manualSheetId">Dán Spreadsheet ID hoặc URL Google Sheet</label>
          <input id="manualSheetId" type="text" placeholder="https://docs.google.com/spreadsheets/d/1AbC.../edit hoặc 1AbC..." />
          <div class="row">
            <button id="selectManualBtn" class="btn btn-primary">Kiểm tra &amp; Kết nối</button>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>🚀 Kết nối App Bitwarden chính chủ</h2>
        <p style="color: var(--muted); margin-top: 4px;">
          Mở <strong>Bitwarden Extension</strong> (Chrome/Edge/Firefox), <strong>Bitwarden Desktop</strong> (Windows/macOS) hoặc <strong>Bitwarden Mobile</strong> (iOS/Android):
        </p>
        <label>Server URL (Chọn "Self-hosted" ở màn hình đăng nhập và dán URL này)</label>
        <div class="code-box">
          <span id="serverUrlText"></span>
          <button id="copyUrlBtn" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;">Copy</button>
        </div>

        <label>Email dùng để Tạo tài khoản / Đăng nhập trên Bitwarden</label>
        <div class="code-box">
          <span id="bitwardenEmailText"></span>
          <button id="copyEmailBtn" class="btn btn-secondary" style="padding:6px 12px;font-size:12px;">Copy</button>
        </div>
      </div>
    </div>
  </div>

  <script>
    const $ = (id) => document.getElementById(id);
    let currentState = null;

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
        fSel.innerHTML = '<option value="">-- Tạo thư mục mới / Lưu ở gốc Drive --</option>';
        for (const f of fRes.folders || []) {
          const opt = document.createElement('option');
          opt.value = f.id;
          opt.textContent = f.name;
          fSel.appendChild(opt);
        }

        const sSel = $('existingSheetSelect');
        sSel.innerHTML = '<option value="">-- Chọn 1 Google Sheet --</option>';
        for (const s of sRes.sheets || []) {
          const opt = document.createElement('option');
          opt.value = s.id;
          opt.textContent = s.name + ' (' + s.id.slice(0, 8) + '...)';
          sSel.appendChild(opt);
        }
      } catch (e) {
        showToast('Không tải được danh sách Drive: ' + e.message, false);
      }
    }

    function renderState(me) {
      currentState = me;
      $('serverUrlText').textContent = window.location.origin;

      if (!me.authenticated) {
        $('guestView').classList.remove('hidden');
        $('authedView').classList.add('hidden');
        $('headerActions').classList.add('hidden');
        return;
      }

      $('guestView').classList.add('hidden');
      $('authedView').classList.remove('hidden');
      $('headerActions').classList.remove('hidden');
      $('userBadge').textContent = me.email;
      $('bitwardenEmailText').textContent = me.email;

      if (me.pickerConfig && me.pickerConfig.enabled) {
        $('pickerBtn').classList.remove('hidden');
      }

      if (me.binding && me.binding.spreadsheetId) {
        $('bindingStatusBadge').textContent = 'Đã kết nối';
        $('bindingStatusBadge').className = 'badge ok';
        $('bindingDetails').classList.remove('hidden');
        $('boundFolderName').textContent = me.binding.folderName || 'Gốc Google Drive';
        $('boundSheetName').textContent = me.binding.spreadsheetName || 'Google Sheet';
        $('boundSheetId').textContent = me.binding.spreadsheetId;
        $('openSheetLink').href = 'https://docs.google.com/spreadsheets/d/' + encodeURIComponent(me.binding.spreadsheetId) + '/edit';
      } else {
        $('bindingStatusBadge').textContent = 'Chưa chọn Sheet';
        $('bindingStatusBadge').className = 'badge warn';
        $('bindingDetails').classList.add('hidden');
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

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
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
        showToast('Đã tạo và cấu hình Google Sheet thành công!');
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
        showToast('Vui lòng chọn hoặc nhập Spreadsheet ID', false);
        return;
      }
      await api('/portal/api/drive/select-sheet', {
        method: 'POST',
        body: JSON.stringify({ spreadsheetId }),
      });
      showToast('Đã kết nối Google Sheet thành công!');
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
      if (!confirm('Ngắt kết nối Google Sheet khỏi server này? (File trên Drive của bạn vẫn giữ nguyên)')) return;
      try {
        await api('/portal/api/disconnect', { method: 'POST' });
        showToast('Đã ngắt kết nối và xóa token khỏi server.');
        renderState({ authenticated: false });
      } catch (e) {
        showToast(e.message, false);
      }
    });

    $('logoutBtn').addEventListener('click', async () => {
      await api('/portal/api/logout', { method: 'POST' });
      renderState({ authenticated: false });
    });

    $('copyUrlBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('serverUrlText').textContent);
      showToast('Đã copy Server URL!');
    });
    $('copyEmailBtn').addEventListener('click', () => {
      navigator.clipboard.writeText($('bitwardenEmailText').textContent);
      showToast('Đã copy Email!');
    });

    init();
  </script>
</body>
</html>`;
}
