const $ = (id) => document.getElementById(id);

let currentState = null;
let toastTimer = null;
let settingsDirty = false;
let settingsInitialized = false;
let isLoadingState = false;
const busyActions = new Map();

function isActionBusy(actionKey) {
  return busyActions.has(actionKey);
}

function showToast(message, type = 'info') {
  const el = $('toast');
  el.textContent = message;
  el.className = `toast ${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.add('hidden');
  }, 4500);
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeHttpUrl(url) {
  if (typeof url !== 'string') return '';
  // Reject ASCII control characters (including tabs/newlines/NUL) anywhere in input
  if (/[\u0000-\u001F\u007F]/.test(url)) return '';
  const trimmed = url.trim();
  if (!trimmed) return '';
  // Require explicit http:// or https:// followed by a non-slash/non-backslash/non-space host char
  // Blocks javascript:, data:, vbscript:, relative URLs, protocol-relative //evil.com, https:///evil.com
  if (!/^https?:\/\/[^/\s\\]/i.test(trimmed)) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '';
    }
    if (!parsed.hostname) return '';
    return parsed.href;
  } catch {
    return '';
  }
}

function formatTime(iso) {
  if (!iso) return 'Chưa kiểm tra';
  try {
    return new Date(iso).toLocaleString('vi-VN');
  } catch {
    return String(iso);
  }
}

function setSettingsDirty(dirty) {
  settingsDirty = dirty;
  $('unsavedIndicator').classList.toggle('hidden', !dirty);
}

function updateActiveHoursLabel(startTime, endTime) {
  const labelEl = $('activeHoursRangeLabel');
  if (!labelEl) return;
  const start = startTime || ($('activeStartTime') && $('activeStartTime').value) || '16:00';
  const end = endTime || ($('activeEndTime') && $('activeEndTime').value) || '22:00';
  labelEl.textContent = `${start} – ${end}`;
}

let fbAuthModalDismissed = false;

function getApiToken() {
  try {
    if (typeof sessionStorage !== 'undefined' && sessionStorage) {
      return sessionStorage.getItem('fb_api_token') || '';
    }
  } catch {
    // Ignore storage access errors in restricted contexts
  }
  return '';
}

function setApiToken(token) {
  try {
    if (typeof sessionStorage !== 'undefined' && sessionStorage) {
      const clean = String(token || '').trim();
      if (clean) sessionStorage.setItem('fb_api_token', clean);
      else sessionStorage.removeItem('fb_api_token');
    }
  } catch {}
  const btn = $('btnApiToken');
  if (btn) btn.textContent = getApiToken() ? '🔑 Token ✓' : '🔑 API Token';
}

function openApiTokenModal(errMsg = '') {
  const modal = $('apiTokenModal');
  if (!modal) return;
  const errEl = $('apiTokenError');
  const inputEl = $('apiTokenInput');
  if (errEl) errEl.textContent = errMsg || '';
  if (inputEl && modal.classList.contains('hidden')) inputEl.value = getApiToken();
  modal.classList.remove('hidden');
}

function closeApiTokenModal(dismiss = false) {
  const modal = $('apiTokenModal');
  if (modal) modal.classList.add('hidden');
  if (dismiss) fbAuthModalDismissed = true;
}

async function api(url, options = {}) {
  const apiToken = getApiToken();
  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'fetch',
    ...(apiToken ? { 'X-API-Token': apiToken } : {}),
    ...(options.headers || {}),
  };
  const res = await fetch(url, {
    ...options,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data.error || `HTTP ${res.status}`;
    if (res.status === 401 || (res.status === 403 && /token/i.test(String(msg)))) {
      if (!fbAuthModalDismissed) {
        openApiTokenModal(
          res.status === 401
            ? 'Server yêu cầu FB_API_TOKEN để truy cập API.'
            : 'FB_API_TOKEN không hợp lệ — vui lòng nhập lại.'
        );
      }
    }
    throw new Error(msg);
  }
  return data;
}

function buildSettingsPayload() {
  const payload = {
    telegramChatId: $('telegramChatId').value.trim(),
    checkIntervalMinSeconds: Number($('checkIntervalMinSeconds').value) || 13,
    checkIntervalMaxSeconds: Number($('checkIntervalMaxSeconds').value) || 15,
    activeHoursEnabled: $('activeHoursEnabled').checked,
    activeStartTime: $('activeStartTime').value || '16:00',
    activeEndTime: $('activeEndTime').value || '22:00',
    maxPostsPerCheck: Number($('maxPostsPerCheck').value) || 5,
    autoCheckEnabled: $('autoCheckEnabled').checked,
    sendPhoto: $('sendPhoto').checked,
    firstRunNotifyLatest: $('firstRunNotifyLatest').checked,
    enableBotCommands: $('enableBotCommands').checked,
    allowPublicBotAccess: $('allowPublicBotAccess').checked,
    headless: $('headless').checked,
  };

  // Only include secrets when explicitly entered (never overwrite saved secret with "")
  const botToken = $('telegramBotToken').value.trim();
  if (botToken) {
    payload.telegramBotToken = botToken;
  }

  const accessPin = $('botAccessPin').value.trim();
  const clearPinEl = $('clearBotAccessPin');
  if (accessPin) {
    payload.botAccessPin = accessPin;
  } else if (clearPinEl && clearPinEl.checked) {
    payload.clearBotAccessPin = true;
  }

  // Only include maxPostAgeMinutes when non-empty (blank input must NEVER become 0)
  const rawMaxAge = String($('maxPostAgeMinutes').value ?? '').trim();
  if (rawMaxAge !== '') {
    const parsedMaxAge = Number(rawMaxAge);
    if (Number.isFinite(parsedMaxAge) && parsedMaxAge >= 0) {
      payload.maxPostAgeMinutes = parsedMaxAge;
    }
  }

  // chromePath is env-only (CHROME_PATH in .env) and must NEVER be sent in PUT /api/settings
  return payload;
}

function renderState(state, { forceSyncSettings = false } = {}) {
  currentState = state;
  renderAlertBanner(state);
  renderStatus(state.monitor || {}, state.auth || {});
  renderSettings(state.settings || {}, forceSyncSettings);
  renderSubscribers(state.subscribers || []);
  renderAuthStatus(state.auth || {});
  renderPages(state.pages || []);
  renderPosts(state.posts || []);
  renderLogs(state.logs || []);
}

function renderAlertBanner(state) {
  const banner = $('alertBanner');
  const authBlockedPages = (state.pages || []).filter((p) => p.enabled && p.authRequired);
  const hasFbAuth = Boolean(state.auth?.fbLoggedIn || state.auth?.hasAuthCookies);
  const hasTelegram = Boolean(state.settings?.hasTelegramBotToken && state.settings?.telegramChatId);

  const alerts = [];

  if (authBlockedPages.length > 0 && !hasFbAuth) {
    const names = authBlockedPages.map((p) => escapeHtml(p.name)).join(', ');
    const browserName = escapeHtml(state.auth?.detectedBrowserName || 'Trình duyệt');
    const loginDisabled = state.auth?.isLoginWindowOpen || isActionBusy('btnOpenFbLogin') ? 'disabled' : '';
    alerts.push(`
      <div class="alert-row alert-warn">
        <div>
          <strong>🔐 Cần đăng nhập Facebook để đọc: ${names}</strong>
          <div class="hint" style="color:#fde68a">
            Trang cá nhân/giới hạn bị Facebook ẩn nội dung khi chưa đăng nhập. Hãy đăng nhập 1 lần qua ${browserName} hoặc dán Cookies (cần đủ <code>c_user</code> và <code>xs</code>).
          </div>
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-action="open-fb-login" ${loginDisabled}>
          🌐 Mở ${browserName} đăng nhập FB
        </button>
      </div>
    `);
  }

  if (!hasTelegram) {
    alerts.push(`
      <div class="alert-row alert-info">
        <div>
          <strong>🤖 Chưa cấu hình Telegram Bot</strong>
          <div class="hint" style="color:#bfdbfe">
            Hệ thống đã sẵn sàng quét bài Facebook, nhưng cần cấu hình <b>Bot Token</b> (qua <code>.env</code> hoặc cột bên phải) và <b>Chat ID</b> rồi bấm <b>Lưu cài đặt</b> để nhận thông báo.
          </div>
        </div>
      </div>
    `);
  }

  if (alerts.length === 0) {
    banner.classList.add('hidden');
    banner.innerHTML = '';
  } else {
    banner.classList.remove('hidden');
    banner.innerHTML = alerts.join('');
  }
}

function renderStatus(monitor, auth) {
  const badge = $('statusBadge');
  if (auth && auth.isLoginWindowOpen) {
    badge.className = 'badge badge-busy';
    badge.textContent = '🌐 Đang mở cửa sổ đăng nhập FB...';
  } else if (monitor.isChecking) {
    badge.className = 'badge badge-busy';
    badge.textContent = '⏳ Đang quét Facebook...';
  } else if (!monitor.autoCheckEnabled) {
    badge.className = 'badge badge-paused';
    badge.textContent = '⏸ Đang tạm dừng lịch tự động';
  } else if (monitor.activeHoursEnabled && !monitor.withinActiveHours) {
    badge.className = 'badge badge-paused';
    badge.textContent = `🌙 Ngoài giờ chạy (${monitor.activeStartTime}–${monitor.activeEndTime})`;
  } else {
    badge.className = 'badge badge-idle';
    const rangeText = `${monitor.checkIntervalMinSeconds}–${monitor.checkIntervalMaxSeconds}s`;
    const windowText = monitor.activeHoursEnabled
      ? ` · ${monitor.activeStartTime}–${monitor.activeEndTime}`
      : '';
    badge.textContent = `🟢 Tự động · ${rangeText}${windowText}`;
  }
}

function renderSettings(settings, forceSync = false) {
  const chromePathDisplay = $('chromePathDisplay');
  if (chromePathDisplay) {
    chromePathDisplay.value = settings.chromePath || currentState?.auth?.detectedBrowserPath || '';
  }

  // Không ghi đè cài đặt người dùng đang nhập dở khi tự động làm mới
  if (settingsInitialized && settingsDirty && !forceSync) {
    return;
  }

  // Secret inputs are ALWAYS kept blank; status/hint communicated via placeholder & hint label
  const tokenInput = $('telegramBotToken');
  tokenInput.value = '';
  if (settings.hasTelegramBotToken) {
    tokenInput.placeholder = settings.telegramBotTokenHint
      ? `Đã lưu token (${settings.telegramBotTokenHint}) — để trống để giữ nguyên`
      : 'Đã lưu token (để trống để giữ nguyên)';
  } else {
    tokenInput.placeholder = '123456789:AAH...';
  }

  const tokenHintEl = $('telegramTokenHint');
  if (tokenHintEl) {
    if (settings.hasTelegramBotToken) {
      const hintSuffix = settings.telegramBotTokenHint ? ` (${settings.telegramBotTokenHint})` : '';
      tokenHintEl.textContent = `Đã lưu Bot Token${hintSuffix}. Để trống ô trên nếu muốn giữ nguyên.`;
      tokenHintEl.classList.remove('hidden');
    } else {
      tokenHintEl.textContent = '';
      tokenHintEl.classList.add('hidden');
    }
  }

  $('telegramChatId').value = settings.telegramChatId || '';
  $('checkIntervalMinSeconds').value = settings.checkIntervalMinSeconds || 13;
  $('checkIntervalMaxSeconds').value = settings.checkIntervalMaxSeconds || 15;
  $('activeStartTime').value = settings.activeStartTime || '16:00';
  $('activeEndTime').value = settings.activeEndTime || '22:00';
  updateActiveHoursLabel(settings.activeStartTime || '16:00', settings.activeEndTime || '22:00');
  $('maxPostsPerCheck').value = settings.maxPostsPerCheck || 5;
  $('maxPostAgeMinutes').value =
    settings.maxPostAgeMinutes !== undefined && settings.maxPostAgeMinutes !== null
      ? settings.maxPostAgeMinutes
      : 60;

  $('autoCheckEnabled').checked = Boolean(settings.autoCheckEnabled);
  $('activeHoursEnabled').checked = settings.activeHoursEnabled !== false;
  $('sendPhoto').checked = Boolean(settings.sendPhoto);
  $('firstRunNotifyLatest').checked = Boolean(settings.firstRunNotifyLatest);
  $('enableBotCommands').checked = Boolean(settings.enableBotCommands);
  $('allowPublicBotAccess').checked = Boolean(settings.allowPublicBotAccess);

  const pinInput = $('botAccessPin');
  pinInput.value = '';
  pinInput.placeholder = settings.hasBotAccessPin
    ? 'Đã đặt mã PIN (để trống để giữ nguyên)'
    : 'Để trống nếu không yêu cầu mã PIN';

  const clearPinRow = $('clearBotAccessPinRow');
  const clearPinCheckbox = $('clearBotAccessPin');
  if (clearPinRow) {
    clearPinRow.classList.toggle('hidden', !settings.hasBotAccessPin);
  }
  if (clearPinCheckbox) {
    clearPinCheckbox.checked = false;
  }

  $('headless').checked = Boolean(settings.headless);

  settingsInitialized = true;
  if (forceSync) {
    setSettingsDirty(false);
  }
}

function renderSubscribers(subscribers) {
  const container = $('subscribersList');
  $('subCount').textContent = subscribers.length;

  if (!subscribers || subscribers.length === 0) {
    container.innerHTML = `<div class="empty-state">Chưa có tài khoản nào kết nối. Khi được cấp phép, mở bot trên điện thoại và nhấn <b>Start</b> để nhận thông báo.</div>`;
    return;
  }

  container.innerHTML = subscribers
    .map((s) => {
      const uname = s.username ? `@${escapeHtml(s.username)} · ` : '';
      const deleteBusy = isActionBusy(`sub-delete:${s.chatId}`);
      return `
        <div class="page-item ${s.enabled ? 'enabled' : ''}" style="padding: 10px 12px;">
          <div class="page-left">
            <label class="switch" title="Bật/tắt nhận thông báo cho tài khoản này">
              <input type="checkbox" class="toggle-sub" data-chat-id="${escapeHtml(s.chatId)}" ${s.enabled ? 'checked' : ''} ${deleteBusy ? 'disabled' : ''} />
              <span class="slider"></span>
            </label>
            <div class="page-info">
              <div class="page-title-row">
                <span class="page-name" style="font-size: 13.5px;">${escapeHtml(s.title)}</span>
                <span class="tag">${escapeHtml(s.type || 'private')}</span>
              </div>
              <div class="page-meta">${uname}ID: <code>${escapeHtml(s.chatId)}</code></div>
            </div>
          </div>
          <div class="page-actions">
            <button type="button" class="btn btn-danger-ghost btn-sm btn-delete-sub" data-chat-id="${escapeHtml(s.chatId)}" title="Xóa tài khoản này" ${deleteBusy ? 'disabled' : ''}>${deleteBusy ? '⏳' : '🗑'}</button>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderAuthStatus(auth) {
  const box = $('authStatus');
  const bName = auth.detectedBrowserName || 'Trình duyệt';
  const browserText = auth.detectedBrowserPath
    ? `✅ Trình duyệt (${escapeHtml(bName)}): <code>${escapeHtml(auth.detectedBrowserPath)}</code>`
    : `⚠️ Chưa tìm thấy Cốc Cốc / Chrome / Edge trên máy (cấu hình <code>CHROME_PATH</code> trong <code>.env</code> nếu cần)`;

  let sessionText = `⬜ Phiên đăng nhập ${escapeHtml(bName)}: Chưa đăng nhập (chỉ đọc được trang công khai)`;
  if (auth.isLoginWindowOpen) {
    sessionText = `⏳ Cửa sổ ${escapeHtml(bName)} đăng nhập đang mở — hãy đăng nhập rồi đóng cửa sổ`;
  } else if (auth.fbLoggedIn) {
    sessionText = `✅ Phiên đăng nhập ${escapeHtml(bName)}: <b>Đã đăng nhập Facebook</b>`;
  }

  let cookieText = '⬜ Cookies Facebook: Không có';
  if (auth.hasCookies && auth.hasAuthCookies) {
    cookieText = '✅ Cookies Facebook: <b>Đã lưu (có đủ phiên đăng nhập <code>c_user</code> + <code>xs</code>)</b>';
  } else if (auth.hasCookies) {
    cookieText = '⚠️ Cookies Facebook: Đã lưu nhưng thiếu <code>c_user</code> hoặc <code>xs</code> (chưa đủ phiên đăng nhập)';
  }

  box.innerHTML = `<div>${browserText}</div><div>${sessionText}</div><div>${cookieText}</div>`;

  const chromePathDisplay = $('chromePathDisplay');
  if (chromePathDisplay) {
    chromePathDisplay.value = currentState?.settings?.chromePath || auth.detectedBrowserPath || '';
  }

  // Guard active in-flight buttons so 5s polling never clobbers disabled/loading state
  const openBtn = $('btnOpenFbLogin');
  if (!isActionBusy('btnOpenFbLogin')) {
    openBtn.textContent = `🌐 Mở ${bName} đăng nhập FB`;
    openBtn.disabled = Boolean(auth.isLoginWindowOpen);
  } else {
    openBtn.disabled = true;
  }

  const cancelBtn = $('btnCancelFbLogin');
  cancelBtn.classList.toggle('hidden', !auth.isLoginWindowOpen && !isActionBusy('btnCancelFbLogin'));
  if (isActionBusy('btnCancelFbLogin')) {
    cancelBtn.disabled = true;
  }

  const deleteCookiesBtn = $('btnDeleteCookies');
  deleteCookiesBtn.classList.toggle('hidden', !auth.hasCookies && !isActionBusy('btnDeleteCookies'));
  if (isActionBusy('btnDeleteCookies')) {
    deleteCookiesBtn.disabled = true;
  }

  const clearSessionBtn = $('btnClearSession');
  clearSessionBtn.classList.toggle(
    'hidden',
    (!auth.hasBrowserProfile || auth.isLoginWindowOpen) && !isActionBusy('btnClearSession')
  );
  if (isActionBusy('btnClearSession')) {
    clearSessionBtn.disabled = true;
  }
}

function renderPages(pages) {
  const list = $('pagesList');
  const enabledCount = pages.filter((p) => p.enabled).length;
  $('enabledCount').textContent = enabledCount;
  $('totalCount').textContent = pages.length;

  if (pages.length === 0) {
    list.innerHTML = `<div class="empty-state">Chưa có trang Facebook nào. Hãy thêm trang ở khung phía trên.</div>`;
    return;
  }

  list.innerHTML = pages
    .map((p) => {
      const modeLabel = p.mode === 'rss' ? 'RSS' : (currentState?.auth?.detectedBrowserName || 'Trình duyệt');
      const statusTag = p.enabled
        ? '<span class="tag tag-on">🔔 Đang bật thông báo</span>'
        : '<span class="tag tag-off">🔕 Đang tắt</span>';

      const authTag = p.authRequired
        ? '<span class="tag tag-warn">🔐 Cần đăng nhập FB</span>'
        : '';

      const errNum = Number(p.consecutiveErrors) || 0;
      const errCount = errNum > 1 ? ` (lỗi ${errNum} lần liên tiếp)` : '';
      const lastErr = p.lastError
        ? `<div class="page-error">⚠️ ${escapeHtml(p.lastError)}${errCount}</div>`
        : '';

      const safeLastPostUrl = sanitizeHttpUrl(p.lastPostUrl);
      const lastPostLink = safeLastPostUrl
        ? ` · <a href="${escapeHtml(safeLastPostUrl)}" target="_blank" rel="noopener noreferrer" style="color:#93c5fd">Bài mới nhất</a>`
        : '';

      const safePageUrl = sanitizeHttpUrl(p.url);
      const pageUrlHtml = safePageUrl
        ? `<a class="page-url" href="${escapeHtml(safePageUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(p.url)}</a>`
        : `<span class="page-url">${escapeHtml(p.url)}</span>`;

      const checkBusy = isActionBusy(`page-check:${p.id}`);
      const sendBusy = isActionBusy(`page-send:${p.id}`);
      const deleteBusy = isActionBusy(`page-delete:${p.id}`);
      const anyPageBusy = checkBusy || sendBusy || deleteBusy;

      return `
        <div class="page-item ${p.enabled ? 'enabled' : ''}" data-id="${escapeHtml(p.id)}">
          <div class="page-left">
            <label class="switch" title="Bật/tắt thông báo cho trang này">
              <input type="checkbox" class="toggle-page" data-id="${escapeHtml(p.id)}" ${p.enabled ? 'checked' : ''} ${deleteBusy ? 'disabled' : ''} />
              <span class="slider"></span>
            </label>
            <div class="page-info">
              <div class="page-title-row">
                <span class="page-name">${escapeHtml(p.name)}</span>
                ${statusTag}
                <span class="tag">${escapeHtml(modeLabel)}</span>
                ${authTag}
              </div>
              ${pageUrlHtml}
              <div class="page-meta">
                Kiểm tra gần nhất: ${escapeHtml(formatTime(p.lastCheckedAt))}${lastPostLink}
              </div>
              ${lastErr}
            </div>
          </div>
          <div class="page-actions">
            <button type="button" class="btn btn-ghost btn-sm btn-check-one" data-id="${escapeHtml(p.id)}" title="Kiểm tra bài mới của trang này" ${anyPageBusy ? 'disabled' : ''}>
              ${checkBusy ? '⏳...' : '🔎 Quét'}
            </button>
            <button type="button" class="btn btn-secondary btn-sm btn-send-latest" data-id="${escapeHtml(p.id)}" title="Đọc và gửi thử bài mới nhất lên Telegram ngay" ${anyPageBusy ? 'disabled' : ''}>
              ${sendBusy ? '⏳...' : '📤 Gửi thử'}
            </button>
            <button type="button" class="btn btn-danger-ghost btn-sm btn-delete-page" data-id="${escapeHtml(p.id)}" title="Xóa trang" ${anyPageBusy ? 'disabled' : ''}>
              ${deleteBusy ? '⏳' : '🗑'}
            </button>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderPosts(posts) {
  const container = $('postsList');
  if (!posts || posts.length === 0) {
    container.innerHTML = `<div class="empty-state">Chưa có bài đăng nào được ghi nhận. Hãy bấm "Quét" hoặc "Kiểm tra các trang đã chọn".</div>`;
    return;
  }

  container.innerHTML = posts
    .map((post) => {
      const safeImageUrl = sanitizeHttpUrl(post.imageUrl);
      const thumb = safeImageUrl
        ? `<img class="post-thumb" src="${escapeHtml(safeImageUrl)}" alt="Ảnh bài viết" />`
        : '';
      const badge = post.notified
        ? '<span style="color:#86efac">✅ Đã báo Telegram</span>'
        : `<span style="color:#fbbf24">ℹ️ ${escapeHtml(post.notifyError || 'Chưa gửi')}</span>`;

      const safePostUrl = sanitizeHttpUrl(post.url);
      const postLink = safePostUrl
        ? `<a href="${escapeHtml(safePostUrl)}" target="_blank" rel="noopener noreferrer" style="color:#60a5fa">Mở trên Facebook ↗</a>`
        : `<span class="hint">Liên kết không hợp lệ</span>`;

      return `
        <div class="post-card">
          ${thumb}
          <div class="post-body">
            <div class="post-header">
              <strong>${escapeHtml(post.pageName)}</strong>
              <span>${escapeHtml(formatTime(post.detectedAt))}</span>
            </div>
            <div class="post-text">${escapeHtml(post.text)}</div>
            <div class="post-footer">
              ${badge}
              ${postLink}
            </div>
          </div>
        </div>
      `;
    })
    .join('');

  // Attach programmatic error handler to hide broken thumbnails (no inline event attributes)
  if (typeof container.querySelectorAll === 'function') {
    container.querySelectorAll('img.post-thumb').forEach((img) => {
      img.addEventListener('error', () => {
        img.style.display = 'none';
      });
    });
  }
}

function renderLogs(logs) {
  const container = $('logsList');
  if (!logs || logs.length === 0) {
    container.innerHTML = `<div class="empty-state">Chưa có nhật ký.</div>`;
    return;
  }

  const allowedLevels = new Set(['info', 'success', 'warn', 'error']);
  container.innerHTML = logs
    .map((log) => {
      const safeLevel = allowedLevels.has(log.level) ? log.level : 'info';
      return `
      <div class="log-item log-${safeLevel}">
        <span class="log-time">${escapeHtml(formatTime(log.createdAt))}</span>
        <div>${escapeHtml(log.message)}</div>
      </div>
    `;
    })
    .join('');
}

async function loadState() {
  if (isLoadingState) return;
  isLoadingState = true;
  try {
    const state = await api('/api/state');
    renderState(state);
  } catch (err) {
    showToast(`Không tải được trạng thái: ${err.message}`, 'error');
  } finally {
    isLoadingState = false;
  }
}

// ===== Event Listeners =====

// Delegated listener for alert banner actions (replaces inline click attribute)
$('alertBanner').addEventListener('click', (e) => {
  const trigger = e.target.closest('[data-action="open-fb-login"]');
  if (!trigger) return;
  const loginBtn = $('btnOpenFbLogin');
  if (loginBtn && !loginBtn.disabled) {
    loginBtn.click();
  }
});

// Capture-phase delegated image error listener (replaces inline error attribute)
$('postsList').addEventListener(
  'error',
  (e) => {
    if (e.target && e.target.tagName === 'IMG' && e.target.classList.contains('post-thumb')) {
      e.target.style.display = 'none';
    }
  },
  true
);

$('settingsForm').addEventListener('input', (e) => {
  if (e.target && e.target.id === 'chromePathDisplay') return;
  if (e.target && e.target.id === 'botAccessPin' && e.target.value.trim()) {
    const clearPin = $('clearBotAccessPin');
    if (clearPin) clearPin.checked = false;
  }
  if (e.target && (e.target.id === 'activeStartTime' || e.target.id === 'activeEndTime')) {
    updateActiveHoursLabel();
  }
  setSettingsDirty(true);
});

$('settingsForm').addEventListener('change', (e) => {
  if (e.target && e.target.id === 'chromePathDisplay') return;
  if (e.target && e.target.id === 'clearBotAccessPin' && e.target.checked) {
    $('botAccessPin').value = '';
  }
  if (e.target && (e.target.id === 'activeStartTime' || e.target.id === 'activeEndTime')) {
    updateActiveHoursLabel();
  }
  setSettingsDirty(true);
});

$('pageMode').addEventListener('change', () => {
  const isRss = $('pageMode').value === 'rss';
  $('rssUrlField').classList.toggle('hidden', !isRss);
  $('pageRssUrl').required = isRss;
});

$('addPageForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const payload = {
      url: $('pageUrl').value.trim(),
      name: $('pageName').value.trim(),
      mode: $('pageMode').value,
      rssUrl: $('pageRssUrl').value.trim(),
      enabled: $('pageEnabled').checked,
    };
    const res = await api('/api/pages', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    $('pageUrl').value = '';
    $('pageName').value = '';
    $('pageRssUrl').value = '';
    renderState(res.state);
    showToast(`Đã thêm trang "${res.page.name}"!`, 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

$('pagesList').addEventListener('change', async (e) => {
  if (!e.target.classList.contains('toggle-page')) return;
  const id = e.target.dataset.id;
  const enabled = e.target.checked;
  try {
    const res = await api(`/api/pages/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    });
    renderState(res.state);
    showToast(`${enabled ? 'Đã bật' : 'Đã tắt'} thông báo cho "${res.page.name}"`, 'success');
  } catch (err) {
    e.target.checked = !enabled;
    showToast(err.message, 'error');
  }
});

$('pagesList').addEventListener('click', async (e) => {
  const checkBtn = e.target.closest('.btn-check-one');
  const sendLatestBtn = e.target.closest('.btn-send-latest');
  const deleteBtn = e.target.closest('.btn-delete-page');

  if (checkBtn || sendLatestBtn) {
    const btn = checkBtn || sendLatestBtn;
    const id = btn.dataset.id;
    const forceNotifyLatest = Boolean(sendLatestBtn);
    const actionKey = `${forceNotifyLatest ? 'page-send' : 'page-check'}:${id}`;
    if (isActionBusy(actionKey)) return;

    const origText = btn.textContent;
    busyActions.set(actionKey, { loadingText: '⏳...' });
    btn.disabled = true;
    btn.textContent = '⏳...';

    try {
      const res = await api(`/api/pages/${encodeURIComponent(id)}/check`, {
        method: 'POST',
        body: JSON.stringify({ forceNotifyLatest }),
      });
      busyActions.delete(actionKey);
      renderState(res.state);
      if (res.result.error) {
        showToast(`Lỗi quét: ${res.result.error}`, 'error');
      } else if (res.result.notifiedCount > 0) {
        showToast(`Đã gửi ${res.result.notifiedCount} bài lên Telegram!`, 'success');
      } else {
        showToast(`Quét xong (${res.result.found} bài) — chưa có bài mới hơn.`, 'info');
      }
    } catch (err) {
      busyActions.delete(actionKey);
      if (currentState) renderPages(currentState.pages || []);
      showToast(err.message, 'error');
    } finally {
      busyActions.delete(actionKey);
      btn.disabled = false;
      btn.textContent = origText;
    }
    return;
  }

  if (deleteBtn) {
    const id = deleteBtn.dataset.id;
    const actionKey = `page-delete:${id}`;
    if (isActionBusy(actionKey)) return;
    if (!confirm('Bạn có chắc muốn xóa trang này khỏi danh sách theo dõi?')) return;

    const origText = deleteBtn.textContent;
    busyActions.set(actionKey, { loadingText: '⏳' });
    deleteBtn.disabled = true;
    deleteBtn.textContent = '⏳';

    try {
      const res = await api(`/api/pages/${encodeURIComponent(id)}`, { method: 'DELETE' });
      busyActions.delete(actionKey);
      renderState(res.state);
      showToast(`Đã xóa trang "${res.removed.name}"`, 'info');
    } catch (err) {
      busyActions.delete(actionKey);
      if (currentState) renderPages(currentState.pages || []);
      showToast(err.message, 'error');
    } finally {
      busyActions.delete(actionKey);
      deleteBtn.disabled = false;
      deleteBtn.textContent = origText;
    }
  }
});

$('btnEnableAll').addEventListener('click', async () => {
  const btn = $('btnEnableAll');
  if (isActionBusy('btnEnableAll')) return;
  const orig = btn.textContent;
  busyActions.set('btnEnableAll', { loadingText: '⏳ Đang bật...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang bật...';
  try {
    const res = await api('/api/pages/bulk-toggle', {
      method: 'POST',
      body: JSON.stringify({ enabled: true }),
    });
    renderState(res.state);
    showToast('Đã bật thông báo cho tất cả trang', 'success');
  } catch (err) {
    showToast(`Bật tất cả thất bại: ${err.message}`, 'error');
  } finally {
    busyActions.delete('btnEnableAll');
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('btnDisableAll').addEventListener('click', async () => {
  const btn = $('btnDisableAll');
  if (isActionBusy('btnDisableAll')) return;
  const orig = btn.textContent;
  busyActions.set('btnDisableAll', { loadingText: '⏳ Đang tắt...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang tắt...';
  try {
    const res = await api('/api/pages/bulk-toggle', {
      method: 'POST',
      body: JSON.stringify({ enabled: false }),
    });
    renderState(res.state);
    showToast('Đã tắt thông báo cho tất cả trang', 'info');
  } catch (err) {
    showToast(`Tắt tất cả thất bại: ${err.message}`, 'error');
  } finally {
    busyActions.delete('btnDisableAll');
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('btnCheckAll').addEventListener('click', async () => {
  const btn = $('btnCheckAll');
  if (isActionBusy('btnCheckAll')) return;
  const orig = btn.textContent;
  busyActions.set('btnCheckAll', { loadingText: '⏳ Đang kiểm tra...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang kiểm tra...';
  try {
    const res = await api('/api/check-all', { method: 'POST' });
    renderState(res.state);
    if (res.summary.skipped && res.summary.reason) {
      showToast(res.summary.reason, 'error');
    } else {
      showToast(
        `Đã kiểm tra ${res.summary.checked} trang · Gửi ${res.summary.notified} bài mới · Lỗi: ${res.summary.errors}`,
        res.summary.errors > 0 ? 'error' : 'success'
      );
    }
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    busyActions.delete('btnCheckAll');
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('btnRefresh').addEventListener('click', loadState);

$('subscribersList').addEventListener('change', async (e) => {
  if (!e.target.classList.contains('toggle-sub')) return;
  const chatId = e.target.dataset.chatId;
  const enabled = e.target.checked;
  try {
    const res = await api(`/api/subscribers/${encodeURIComponent(chatId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    });
    renderState(res.state);
    showToast(`${enabled ? 'Đã bật' : 'Đã tắt'} thông báo cho tài khoản ${res.subscriber.title}`, 'success');
  } catch (err) {
    e.target.checked = !enabled;
    showToast(err.message, 'error');
  }
});

$('subscribersList').addEventListener('click', async (e) => {
  const delBtn = e.target.closest('.btn-delete-sub');
  if (!delBtn) return;
  const chatId = delBtn.dataset.chatId;
  const actionKey = `sub-delete:${chatId}`;
  if (isActionBusy(actionKey)) return;
  if (!confirm('Xóa tài khoản Telegram này khỏi danh sách nhận thông báo?')) return;

  const origText = delBtn.textContent;
  busyActions.set(actionKey, { loadingText: '⏳' });
  delBtn.disabled = true;
  delBtn.textContent = '⏳';

  try {
    const res = await api(`/api/subscribers/${encodeURIComponent(chatId)}`, { method: 'DELETE' });
    busyActions.delete(actionKey);
    renderState(res.state);
    showToast(`Đã xóa tài khoản ${res.removed.title}`, 'info');
  } catch (err) {
    busyActions.delete(actionKey);
    if (currentState) renderSubscribers(currentState.subscribers || []);
    showToast(err.message, 'error');
  } finally {
    busyActions.delete(actionKey);
    delBtn.disabled = false;
    delBtn.textContent = origText;
  }
});

$('settingsForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (isActionBusy('btnSaveSettings')) return;
  const saveBtn = $('btnSaveSettings');
  const origText = saveBtn ? saveBtn.textContent : '';
  busyActions.set('btnSaveSettings', { loadingText: '⏳ Đang lưu...' });
  if (saveBtn) {
    saveBtn.disabled = true;
    saveBtn.textContent = '⏳ Đang lưu...';
  }
  try {
    const payload = buildSettingsPayload();
    const res = await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
    renderState(res.state, { forceSyncSettings: true });
    showToast('Đã lưu cài đặt thành công!', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    busyActions.delete('btnSaveSettings');
    if (saveBtn) {
      saveBtn.disabled = false;
      saveBtn.textContent = origText;
    }
  }
});

$('btnTestTelegram').addEventListener('click', async () => {
  const btn = $('btnTestTelegram');
  if (isActionBusy('btnTestTelegram')) return;
  const orig = btn.textContent;
  busyActions.set('btnTestTelegram', { loadingText: '⏳ Đang gửi...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang gửi...';
  try {
    const body = {};
    const tokenVal = $('telegramBotToken').value.trim();
    const chatIdVal = $('telegramChatId').value.trim();
    if (tokenVal) body.telegramBotToken = tokenVal;
    if (chatIdVal) body.telegramChatId = chatIdVal;

    const res = await api('/api/telegram/test', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    showToast(`Gửi tin thử thành công qua @${res.bot.username}!`, 'success');
    loadState();
  } catch (err) {
    showToast(`Gửi tin thử thất bại: ${err.message}`, 'error');
  } finally {
    busyActions.delete('btnTestTelegram');
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('btnDetectChat').addEventListener('click', async () => {
  const btn = $('btnDetectChat');
  if (isActionBusy('btnDetectChat')) return;
  const box = $('detectedChats');
  box.classList.remove('hidden');
  box.innerHTML = '<span class="hint">Đang tìm tin nhắn gần nhất gửi tới Bot...</span>';

  const orig = btn.textContent;
  busyActions.set('btnDetectChat', { loadingText: '⏳...' });
  btn.disabled = true;
  btn.textContent = '⏳...';
  try {
    const tokenVal = $('telegramBotToken').value.trim();
    const body = tokenVal ? { telegramBotToken: tokenVal } : {};
    const res = await api('/api/telegram/detect-chats', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    if (!res.chats || res.chats.length === 0) {
      box.innerHTML =
        '<span class="hint">Chưa thấy tin nhắn nào. Hãy mở Telegram, nhắn <b>/start</b> cho Bot của bạn rồi bấm "Tìm ID" lại.</span>';
      return;
    }
    box.innerHTML = res.chats
      .map(
        (c) => `
        <button type="button" class="chat-chip" data-chat-id="${escapeHtml(c.id)}">
          <strong>${escapeHtml(c.title)}</strong> (${escapeHtml(c.type)}) — <code>${escapeHtml(c.id)}</code>
        </button>
      `
      )
      .join('');
  } catch (err) {
    box.innerHTML = `<span class="page-error">${escapeHtml(err.message)}</span>`;
  } finally {
    busyActions.delete('btnDetectChat');
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('detectedChats').addEventListener('click', (e) => {
  const chip = e.target.closest('.chat-chip');
  if (!chip) return;
  $('telegramChatId').value = chip.dataset.chatId;
  setSettingsDirty(true);
  $('detectedChats').classList.add('hidden');
  showToast(`Đã chọn Chat ID: ${chip.dataset.chatId}. Nhấn "Lưu cài đặt" để lưu.`, 'info');
});

$('btnOpenFbLogin').addEventListener('click', async () => {
  const btn = $('btnOpenFbLogin');
  if (isActionBusy('btnOpenFbLogin')) return;
  const orig = btn.textContent;
  busyActions.set('btnOpenFbLogin', { loadingText: '⏳ Đang mở...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang mở...';
  try {
    const res = await api('/api/browser/login', { method: 'POST' });
    busyActions.delete('btnOpenFbLogin');
    if (res.state) renderState(res.state);
    showToast(res.message, 'info');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    busyActions.delete('btnOpenFbLogin');
    btn.disabled = false;
    btn.textContent = orig;
    if (currentState) {
      renderAlertBanner(currentState);
      if (currentState.auth) {
        renderAuthStatus(currentState.auth);
      }
    }
  }
});

$('btnCancelFbLogin').addEventListener('click', async () => {
  const btn = $('btnCancelFbLogin');
  if (isActionBusy('btnCancelFbLogin')) return;
  const orig = btn.textContent;
  busyActions.set('btnCancelFbLogin', { loadingText: '⏳ Đang đóng...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang đóng...';
  try {
    const res = await api('/api/browser/login/cancel', { method: 'POST' });
    busyActions.delete('btnCancelFbLogin');
    if (res.state) renderState(res.state);
    showToast('Đã đóng cửa sổ đăng nhập trình duyệt.', 'info');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    busyActions.delete('btnCancelFbLogin');
    btn.disabled = false;
    btn.textContent = orig;
    if (currentState?.auth) {
      renderAuthStatus(currentState.auth);
    }
  }
});

$('btnClearSession').addEventListener('click', async () => {
  const btn = $('btnClearSession');
  if (isActionBusy('btnClearSession')) return;
  const browserName = currentState?.auth?.detectedBrowserName || 'trình duyệt';
  if (!confirm(`Xóa phiên đăng nhập Facebook đã lưu trong ${browserName}?`)) return;

  const orig = btn.textContent;
  busyActions.set('btnClearSession', { loadingText: '⏳ Đang xóa...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang xóa...';
  try {
    const res = await api('/api/browser/session', { method: 'DELETE' });
    busyActions.delete('btnClearSession');
    renderState(res.state);
    showToast(`Đã xóa phiên đăng nhập ${browserName}`, 'info');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    busyActions.delete('btnClearSession');
    btn.disabled = false;
    btn.textContent = orig;
    if (currentState?.auth) {
      renderAuthStatus(currentState.auth);
    }
  }
});

$('btnToggleCookieBox').addEventListener('click', () => {
  $('cookieBox').classList.toggle('hidden');
});

$('btnSaveCookies').addEventListener('click', async () => {
  const btn = $('btnSaveCookies');
  if (isActionBusy('btnSaveCookies')) return;
  const orig = btn.textContent;
  busyActions.set('btnSaveCookies', { loadingText: '⏳ Đang lưu...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang lưu...';
  try {
    const res = await api('/api/cookies', {
      method: 'POST',
      body: JSON.stringify({ cookiesJson: $('cookiesJsonInput').value }),
    });
    $('cookiesJsonInput').value = '';
    $('cookieBox').classList.add('hidden');
    renderState(res.state);
    showToast(
      res.hasAuthCookies
        ? `Đã lưu ${res.count} cookies đăng nhập Facebook (c_user + xs) thành công!`
        : `Đã lưu ${res.count} cookies nhưng thiếu c_user hoặc xs (chưa đủ phiên đăng nhập).`,
      res.hasAuthCookies ? 'success' : 'error'
    );
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    busyActions.delete('btnSaveCookies');
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$('btnDeleteCookies').addEventListener('click', async () => {
  const btn = $('btnDeleteCookies');
  if (isActionBusy('btnDeleteCookies')) return;
  if (!confirm('Xóa file cookies Facebook đã lưu?')) return;

  const orig = btn.textContent;
  busyActions.set('btnDeleteCookies', { loadingText: '⏳ Đang xóa...' });
  btn.disabled = true;
  btn.textContent = '⏳ Đang xóa...';
  try {
    const res = await api('/api/cookies', { method: 'DELETE' });
    busyActions.delete('btnDeleteCookies');
    renderState(res.state);
    showToast('Đã xóa cookies', 'info');
  } catch (err) {
    showToast(`Xóa cookies thất bại: ${err.message}`, 'error');
  } finally {
    busyActions.delete('btnDeleteCookies');
    btn.disabled = false;
    btn.textContent = orig;
    if (currentState?.auth) {
      renderAuthStatus(currentState.auth);
    }
  }
});

// Gắn sự kiện cho Modal nhập FB_API_TOKEN
if ($('btnApiToken')) {
  setApiToken(getApiToken());
  $('btnApiToken').addEventListener('click', () => {
    fbAuthModalDismissed = false;
    openApiTokenModal('');
  });
}
if ($('btnCloseApiToken')) {
  $('btnCloseApiToken').addEventListener('click', () => closeApiTokenModal(true));
}
if ($('btnClearApiToken')) {
  $('btnClearApiToken').addEventListener('click', () => {
    setApiToken('');
    fbAuthModalDismissed = false;
    if ($('apiTokenInput')) $('apiTokenInput').value = '';
    showToast('Đã xóa FB_API_TOKEN khỏi phiên trình duyệt', 'info');
  });
}
if ($('apiTokenForm')) {
  $('apiTokenForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const token = ($('apiTokenInput')?.value || '').trim();
    const errEl = $('apiTokenError');
    if (!token) {
      if (errEl) errEl.textContent = 'Vui lòng nhập FB_API_TOKEN.';
      return;
    }
    if (errEl) errEl.textContent = '';
    setApiToken(token);
    fbAuthModalDismissed = false;
    try {
      const state = await api('/api/state');
      closeApiTokenModal(false);
      renderState(state);
      showToast('Đã xác thực FB_API_TOKEN thành công!', 'success');
    } catch (err) {
      if (errEl) errEl.textContent = `Xác thực thất bại: ${err.message}`;
    }
  });
}
if ($('apiTokenModal')) {
  $('apiTokenModal').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) closeApiTokenModal(true);
  });
}

// Tự động làm mới trạng thái mỗi 5 giây (không ghi đè form cài đặt đang sửa hoặc nút đang xử lý)
loadState();
setInterval(loadState, 5000);
