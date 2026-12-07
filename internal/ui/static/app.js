'use strict';

/* Bilingual dictionary. The server ships language-neutral fragments; this
 * dictionary fills every [data-i18n] and composes every [data-msg-key]
 * element. Vietnamese is the default. */
const I18N = {
  vi: {
    'title': 'agent-sandbox',
    'tagline': 'Docker riêng cho AI agent, cô lập trong một container',
    'status.title': 'Trạng thái',
    'status.daemon': 'Docker bên trong',
    'status.up': 'Đang chạy',
    'status.down': 'Không phản hồi',
    'status.hostip': 'IP máy chủ',
    'status.containers': 'Container',
    'status.images': 'Image',
    'status.disk': 'Dung lượng',
    'status.denied': 'Bị chặn gần đây',
    'status.ipMismatch': 'Chứng chỉ server chưa chứa IP này — bấm “Lưu IP” ở mục Kết nối để cấp lại.',
    'status.suggest': 'host.docker.internal phân giải thành {ip} — đây là gateway nhìn từ phía container; nhiều khả năng KHÔNG phải IP LAN mà máy khác chạm được. Chỉ dùng nếu bạn hiểu rõ.',
    'status.useIt': 'Dùng IP này',
    'status.loading': 'Đang tải…',
    'connect.title': 'Kết nối',
    'connect.desc': 'Sao chép lệnh dưới đây và dán ở máy agent (hoặc gửi thẳng cho agent). Muốn đổi IP máy chủ, sửa ô bên dưới rồi bấm Lưu IP — chứng chỉ server được cấp lại, chứng chỉ client vẫn dùng được.',
    'connect.ipLabel': 'IP máy chủ',
    'connect.save': 'Lưu IP',
    'connect.saving': 'Đang lưu…',
    'connect.saved': 'Đã lưu — chứng chỉ server đã cập nhật cho IP mới.',
    'connect.tabAgent': 'Prompt cho agent',
    'connect.tabShell': 'macOS / Linux',
    'connect.tabPS': 'PowerShell',
    'connect.copy': 'Sao chép',
    'connect.copied': 'Đã sao chép',
    'connect.copyFail': 'Không sao chép được — hãy bôi đen và copy thủ công.',
    'connect.warning': 'Ai giữ lệnh này là điều khiển được sandbox — đừng gửi qua chat chung.',
    'connect.empty': 'Đang tải lệnh kết nối…',
    'revoke.title': 'Thu hồi',
    'revoke.desc': 'Xoay sang một CA mới: mọi lệnh kết nối đã cấp trước đó hết hiệu lực ngay lập tức. Sau khi thu hồi, hãy lấy lệnh mới ở mục Kết nối và gửi lại cho agent.',
    'revoke.button': 'Thu hồi chứng chỉ',
    'revoke.confirmTitle': 'Thu hồi chứng chỉ?',
    'revoke.confirmText': 'Mọi lệnh kết nối cũ sẽ chết ngay, kể cả lệnh agent đang dùng. Bạn sẽ phải cấp lại lệnh mới.',
    'revoke.done': 'Đã xoay CA. Hãy lấy lệnh mới ở mục Kết nối và gửi lại cho agent.',
    'revoke.fail': 'Thu hồi thất bại',
    'clean.title': 'Làm sạch',
    'clean.desc': 'Xoá mọi container, image, volume và mạng bên trong sandbox (tương đương `docker system prune -af --volumes`). Dữ liệu trong sandbox mất hết, sandbox vẫn chạy bình thường.',
    'clean.button': 'Dọn sạch sandbox',
    'clean.confirmTitle': 'Dọn sạch sandbox?',
    'clean.confirmText': 'Toàn bộ container, image, volume và mạng bên trong sẽ bị xoá. Không thể hoàn tác.',
    'clean.done': 'Đã xoá {c} container, {i} image, {v} volume, {n} mạng — thu hồi {size}.',
    'clean.fail': 'Làm sạch thất bại',
    'deny.title': 'Nhật ký chặn',
    'deny.desc': '50 request bị chặn gần nhất.',
    'deny.time': 'Thời điểm',
    'deny.method': 'Phương thức',
    'deny.path': 'Đường dẫn',
    'deny.reason': 'Lý do',
    'deny.empty': 'Chưa có request nào bị chặn.',
    'conn.title': 'Kết nối gần đây',
    'conn.desc': 'Các client đã nối vào API của sandbox qua mTLS (20 client gần nhất, cả request được phép lẫn bị chặn).',
    'conn.cn': 'CN',
    'conn.remote': 'Địa chỉ',
    'conn.firstSeen': 'Lần đầu',
    'conn.lastSeen': 'Gần nhất',
    'conn.requests': 'Số request',
    'conn.empty': 'Chưa có client nào kết nối.',
    'dialog.cancel': 'Huỷ',
    'dialog.confirm': 'Xác nhận',
    'footer.note': 'Trang này chỉ để dùng từ localhost — publish cổng UI ra ngoài (0.0.0.0) là cho cả mạng truy cập sandbox.',
    'error.generic': 'Có lỗi xảy ra — thử lại.',
  },
  en: {
    'title': 'agent-sandbox',
    'tagline': 'A private Docker daemon for AI agents, isolated in one container',
    'status.up': 'Running',
    'status.down': 'Not responding',
    'status.title': 'Status',
    'status.daemon': 'Inner Docker daemon',
    'status.hostip': 'Host IP',
    'status.containers': 'Containers',
    'status.images': 'Images',
    'status.disk': 'Disk in use',
    'status.denied': 'Recently blocked',
    'status.ipMismatch': 'The server certificate does not cover this IP yet — click “Save IP” under Connect to reissue it.',
    'status.suggest': 'host.docker.internal resolves to {ip} — that is the host gateway as seen from the container and is often NOT reachable from other machines. Only use it if you know it is right.',
    'status.useIt': 'Use this IP',
    'status.loading': 'Loading…',
    'connect.desc': 'Copy the command below and paste it on the agent machine (or hand it to the agent). To change the host IP, edit the field and click Save — the server certificate is reissued; client certificates keep working.',
    'connect.ipLabel': 'Host IP',
    'connect.title': 'Connect',
    'connect.tabShell': 'macOS / Linux',
    'connect.save': 'Save IP',
    'connect.saving': 'Saving…',
    'connect.saved': 'Saved — the server certificate now covers the new IP.',
    'connect.tabAgent': 'Prompt for agent',
    'connect.tabPS': 'PowerShell',
    'connect.copy': 'Copy',
    'connect.copied': 'Copied',
    'connect.copyFail': 'Could not copy — select the text and copy manually.',
    'connect.warning': 'Anyone holding this command controls the sandbox — do not send it through shared chats.',
    'connect.empty': 'Loading the connection command…',
    'revoke.desc': 'Rotate to a new certificate authority: every connection command issued before stops working immediately. Afterwards fetch a fresh command from Connect and hand it to the agent again.',
    'revoke.title': 'Revoke',
    'revoke.button': 'Revoke certificates',
    'revoke.confirmTitle': 'Revoke certificates?',
    'revoke.confirmText': 'Every previously issued connection command dies immediately, including one an agent is already using. You will need to hand out a new command.',
    'revoke.done': 'CA rotated. Fetch a fresh command from Connect and hand it to the agent again.',
    'revoke.fail': 'Revoke failed',
    'clean.desc': 'Remove every container, image, volume and network inside the sandbox (equivalent to `docker system prune -af --volumes`). Everything stored in the sandbox is lost; the sandbox itself keeps running.',
    'clean.title': 'Clean',
    'clean.button': 'Wipe the sandbox',
    'clean.confirmTitle': 'Wipe the sandbox?',
    'clean.confirmText': 'All containers, images, volumes and networks inside will be deleted. This cannot be undone.',
    'clean.done': 'Deleted {c} containers, {i} images, {v} volumes, {n} networks — reclaimed {size}.',
    'clean.fail': 'Clean failed',
    'deny.title': 'Deny log',
    'deny.desc': 'The 50 most recent blocked requests.',
    'deny.time': 'Time',
    'deny.method': 'Method',
    'deny.path': 'Path',
    'deny.reason': 'Reason',
    'deny.empty': 'No blocked requests yet.',
    'conn.title': 'Recent connections',
    'conn.desc': 'Clients that connected to the sandbox API over mTLS (the 20 most recent, counting allowed and denied requests).',
    'conn.cn': 'CN',
    'conn.remote': 'Address',
    'conn.firstSeen': 'First seen',
    'conn.lastSeen': 'Last seen',
    'conn.requests': 'Requests',
    'conn.empty': 'Nobody has connected yet.',
    'dialog.cancel': 'Cancel',
    'dialog.confirm': 'Confirm',
    'footer.note': 'This page is meant for localhost only — publishing the UI port (0.0.0.0) exposes the sandbox to the whole network.',
    'error.generic': 'Something went wrong — try again.',
  },
};

/* --- i18n plumbing --- */

/* Kept in sync with the Alpine `sandbox` component's `lang` property. */
let currentLang = 'vi';

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.vi[key] || key;
}

/* Fill an element from the dictionary: data-i18n is a plain key;
 * data-msg-key is a template whose {placeholders} come from data-* attrs. */
function fillText(root) {
  document.documentElement.lang = currentLang;
  for (const el of root.querySelectorAll('[data-i18n]')) {
    el.textContent = t(el.dataset.i18n);
  }  for (const el of root.querySelectorAll('[data-msg-key]')) {
    let text = t(el.dataset.msgKey);
    for (const [k, v] of Object.entries(el.dataset)) {
      text = text.replaceAll('{' + k + '}', v);
    }
    el.textContent = text;
  }
  document.title = t('title');
}

function fmtTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso || '';
  return d.toLocaleString(currentLang === 'vi' ? 'vi-VN' : 'en-US');
}

function formatTimes(root) {
  for (const el of root.querySelectorAll('time[datetime]')) {
    el.textContent = fmtTime(el.getAttribute('datetime'));
  }
}

function updateDenyEmpty() {
  const body = document.getElementById('deny-body');
  const empty = document.getElementById('deny-empty');
  if (body && empty) empty.hidden = body.children.length > 0;
}

function updateConnEmpty() {
  const body = document.getElementById('conn-body');
  const empty = document.getElementById('conn-empty');
  if (body && empty) empty.hidden = body.children.length > 0;
}

function refreshText() {
  fillText(document);
  formatTimes(document);
  updateDenyEmpty();
  updateConnEmpty();
}

/* --- Alpine: language state + confirm dialog store --- */

document.addEventListener('alpine:init', () => {
  Alpine.data('sandbox', () => ({
    lang: 'vi',
    tabOn: 'px-3 py-1.5 text-xs font-semibold border border-blue-600 bg-blue-600 text-white cursor-pointer',
    tabOff: 'px-3 py-1.5 text-xs font-semibold border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 text-slate-500 dark:text-slate-400 cursor-pointer',
    init() {
      let saved = null;
      try { saved = localStorage.getItem('agent-sandbox.lang'); } catch (e) { /* no storage */ }
      if (saved && I18N[saved]) this.lang = saved;
      currentLang = this.lang;
      refreshText();
    },
    setLang(next) {
      this.lang = next;
      currentLang = next;
      try { localStorage.setItem('agent-sandbox.lang', next); } catch (e) { /* no storage */ }
      refreshText();
    },
  }));

  Alpine.store('confirm', {
    open: false,
    title: '',
    text: '',
    _resolve: null,
    ask(titleKey, textKey) {
      this.title = t(titleKey);
      this.text = t(textKey);
      this.open = true;
      return new Promise((resolve) => { this._resolve = resolve; });
    },
    answer(value) {
      if (!this.open) return;
      this.open = false;
      if (this._resolve) this._resolve(value);
      this._resolve = null;
    },
  });
});

/* --- copy --- */

async function copyCmd() {
  const pre = document.getElementById('connect-out');
  const text = pre ? pre.textContent : '';
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) { /* fall through to the textarea fallback */ }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let copied = false;
  try { copied = document.execCommand('copy'); } catch (e) { copied = false; }
  ta.remove();
  return copied;
}

/* --- htmx hooks --- */

document.body.addEventListener('htmx:afterSettle', refreshText);

document.body.addEventListener('htmx:responseError', (e) => {
  const sel = e.detail.elt.getAttribute('hx-target');
  const el = sel && document.querySelector(sel);
  if (!el) return;
  let text = t('error.generic');
  try {
    const body = JSON.parse(e.detail.xhr.responseText);
    if (body && body.message) text = body.message;
  } catch (err) { /* non-JSON body: keep the generic text */ }
  el.textContent = text;
  el.classList.remove('text-emerald-600');
  el.classList.add('text-red-600');
});

/* Replace hx-confirm's window.confirm with the Alpine-stored dialog. */
document.body.addEventListener('htmx:confirm', (e) => {
  const elt = e.detail.elt;
  const titleKey = elt.getAttribute('data-confirm-title-key');
  if (!titleKey) return;
  e.preventDefault();
  Alpine.store('confirm')
    .ask(titleKey, elt.getAttribute('data-confirm-text-key'))
    .then((ok) => { if (ok) e.detail.issueRequest(true); });
});

/* Suggestion chip: click fills the IP input. */
document.body.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-use-ip]');
  if (btn) document.getElementById('ip-input').value = btn.getAttribute('data-use-ip');
});

/* --- connect tabs --- */

function selectFormat(fmt) {
  const pre = document.getElementById('connect-out');
  if (!pre) return;
  pre.setAttribute('hx-get', '/api/connect?format=' + encodeURIComponent(fmt));
  for (const btn of document.querySelectorAll('.tabs button')) {
    btn.setAttribute('aria-selected', btn.dataset.format === fmt ? 'true' : 'false');
  }
  htmx.trigger(pre, 'refresh');
}

document.body.addEventListener('click', (e) => {
  const btn = e.target.closest('.tabs button');
  if (btn) selectFormat(btn.dataset.format);
});

/* --- init --- */

htmx.config.includeIndicatorStyles = false;

