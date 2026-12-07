'use strict';

/* Translations live in static/i18n/<lang>.json (embedded in the binary): to
 * add a language, add a JSON file with the same keys and list it in LANGS.
 * The server ships language-neutral fragments; these dictionaries fill every
 * [data-i18n] / [data-i18n-placeholder] and compose every [data-msg-key].
 * Vietnamese is the default and the fallback for missing keys. */
const LANGS = ['vi', 'en'];
const I18N = {};
const i18nReady = Promise.all(LANGS.map((l) =>
  fetch('/static/i18n/' + l + '.json')
    .then((r) => (r.ok ? r.json() : {}))
    .then((d) => { I18N[l] = d; })
    .catch(() => { I18N[l] = {}; })));

/* --- i18n plumbing --- */

/* Kept in sync with the Alpine `sandbox` component's `lang` property. */
let currentLang = 'vi';

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || (I18N.vi && I18N.vi[key]) || key;
}

/* Fill an element from the dictionary: data-i18n is a plain key;
 * data-msg-key is a template whose {placeholders} come from data-* attrs. */
/* fillParams substitutes {placeholders} into a translated string (the dialog
   confirm texts take a container name this way). */
function fillParams(text, params) {
  for (const [k, v] of Object.entries(params || {})) {
    text = text.replaceAll('{' + k + '}', v);
  }
  return text;
}

function fillText(root) {
  document.documentElement.lang = currentLang;
  for (const el of root.querySelectorAll('[data-i18n]')) {
    el.textContent = t(el.dataset.i18n);
  }
  for (const el of root.querySelectorAll('[data-i18n-placeholder]')) {
    el.placeholder = t(el.dataset.i18nPlaceholder);
  }
  for (const el of root.querySelectorAll('[data-msg-key]')) {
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
    tabOn: 'tab-on',
    tabOff: 'tab-off',
    async init() {
      let saved = null;
      try { saved = localStorage.getItem('agent-sandbox.lang'); } catch (e) { /* no storage */ }
      if (saved && LANGS.includes(saved)) this.lang = saved;
      currentLang = this.lang;
      await i18nReady; // fragments that land earlier get refilled here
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
    ask(titleKey, textKey, params) {
      this.title = fillParams(t(titleKey), params);
      this.text = fillParams(t(textKey), params);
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

/* The generated fragment marks what each copy button copies: [data-cmd] is the
   command (the bootstrap step for MCP), the hidden [data-prompt] textarea is
   the agent prompt. Both carry the same one-time token. Nothing generated yet
   means nothing to copy. */
async function copyCmd() {
  const el = await generated('[data-cmd]');
  return el ? copyText(el.textContent) : false;
}

async function copyPrompt() {
  const el = await generated('[data-prompt]');
  return el ? copyText(el.value) : false;
}

/* Copying before generating used to say "could not copy": generate first,
   then copy what came back — one click instead of an error. */
async function generated(selector) {
  const find = () => document.querySelector('#connect-out ' + selector);
  const btn = document.getElementById('gen-btn');
  if (!find() && btn?.disabled) {
    // A generate is in flight: wait for it to land (or be discarded on a
    // mid-flight pill switch), then fall through to a fresh one if needed.
    await new Promise((resolve) => {
      const iv = setInterval(() => { if (!btn?.disabled) { clearInterval(iv); resolve(); } }, 100);
    });
  }
  if (!find()) await generate();
  return find();
}

async function copyText(text) {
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

document.body.addEventListener('htmx:after:settle', refreshText);

document.body.addEventListener('htmx:response:error', (e) => {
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
/* htmx 4 queues triggering events while a request is in flight and replays
   the whole chain (confirm included) when the response lands — a "ghost"
   dialog ~10s after a slow stop. Suppress confirm replays for a short
   window after each issued request (a queued replay lands right when the
   response does; a later real click must work). A dialog that is already
   up also drops the new ask. */
const confirmSuppress = new Map(); // element -> expiry timestamp
const SUPPRESS_MS = 12000; // a slow stop/restart answers within ~10 s
document.body.addEventListener('htmx:confirm', (e) => {
  // htmx 4 moved the element into detail.ctx.sourceElement (detail.elt is gone).
  const elt = (e.detail.ctx && e.detail.ctx.sourceElement) || e.target;
  const titleKey = elt.getAttribute && elt.getAttribute('data-confirm-title-key');
  if (!titleKey) return;
  const store = Alpine.store('confirm');
  const until = confirmSuppress.get(elt) || 0;
  if (store.open || Date.now() < until) {
    e.detail.dropRequest();
    // Say so — a dropped action must never look like a done action.
    const box = document.getElementById('containers-msg');
    if (box) box.textContent = t('containers.pending');
    return;
  }
  if (until) confirmSuppress.delete(elt); // expired — a real click again
  const name = elt.getAttribute('data-confirm-name');
  e.preventDefault();
  store
    .ask(titleKey, elt.getAttribute('data-confirm-text-key'), name ? { name } : null)
    .then((ok) => {
      if (ok) {
        confirmSuppress.set(elt, Date.now() + SUPPRESS_MS); // eat the queued replay
        e.detail.issueRequest(true);
      }
    });
});

/* Suggestion chip: click fills the IP input. */
document.body.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-use-ip]');
  if (btn) document.getElementById('ip-input').value = btn.getAttribute('data-use-ip');
});

/* Host-IP picker: one click picks a LAN IP and saves it (no typing). */
document.body.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-pick-ip]');
  if (!btn || btn.getAttribute('aria-pressed') === 'true') return;
  document.getElementById('ip-input').value = btn.getAttribute('data-pick-ip');
  document.getElementById('ip-form').requestSubmit();
});

/* Prefill the custom field with the IP in use, unless the owner is typing. */
document.body.addEventListener('htmx:after:settle', (e) => {
  if (e.detail.target?.id !== 'ip-choices') return;
  const current = e.detail.target.querySelector('[data-current-ip]')?.getAttribute('data-current-ip');
  const input = document.getElementById('ip-input');
  if (current && input && document.activeElement !== input) input.value = current;
});

/* --- connect: type selector + generate --- */

let currentFormat = 'mcp';

/* Show the "nothing generated yet" hint in the pane. */
function resetConnectPane() {
  const pane = document.getElementById('connect-out');
  if (!pane) return;
  pane.innerHTML = '<span class="text-slate-500" data-i18n="connect.empty"></span>';
  fillText(pane);
}

/* Selecting a type only records it and clears the pane: a command for another
   type must not stay on screen under the wrong button. No token is minted
   until "Generate" is clicked. */
document.body.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-conn]');
  if (!btn || btn.dataset.conn === currentFormat) return;
  currentFormat = btn.dataset.conn;
  for (const b of document.querySelectorAll('[data-conn]')) {
    b.setAttribute('aria-selected', b.dataset.conn === currentFormat ? 'true' : 'false');
  }
  // MCP hands out a token to paste; the docker CLI types a command to run.
  const mcp = currentFormat === 'mcp';
  for (const [id, key] of [['copy-btn', mcp ? 'connect.copyToken' : 'connect.copyCmd'],
                           ['gen-btn', mcp ? 'connect.generate' : 'connect.generateCmd']]) {
    const el = document.getElementById(id);
    if (el) { el.dataset.i18n = key; el.textContent = t(key); }
  }
  resetConnectPane();
});

/* Generate: exactly one request, hence exactly one single-use token. */
document.body.addEventListener('click', (e) => {
  if (e.target.closest('#gen-btn')) generate();
});

/* One error look for the output pane, whether the server refused or the
   network failed. */
function showPaneError(pane, msg) {
  pane.innerHTML = '';
  const span = document.createElement('span');
  span.className = 'text-red-600 dark:text-red-400';
  span.textContent = msg;
  pane.appendChild(span);
}

async function generate() {
  const btn = document.getElementById('gen-btn');
  if (!btn || btn.disabled) return;
  const pane = document.getElementById('connect-out');
  const labelEl = document.getElementById('label-input');
  const reqFormat = currentFormat; // the pill may change while this is in flight
  const params = new URLSearchParams({ format: reqFormat });
  const label = labelEl ? labelEl.value.trim() : '';
  if (label) params.set('label', label);
  btn.disabled = true;
  btn.textContent = t('connect.generating');
  try {
    const res = await fetch('/api/connect/token?' + params, { method: 'POST' });
    const body = await res.text();
    if (reqFormat !== currentFormat) {
      resetConnectPane(); // the answer belongs to a pill the user already left
      return;
    }
    if (res.ok) {
      pane.innerHTML = body;
    } else {
      let msg = t('error.generic');
      try { msg = JSON.parse(body).message || msg; } catch (err) { /* non-JSON */ }
      showPaneError(pane, msg);
    }
  } catch (err) {
    showPaneError(pane, t('error.generic')); // offline / sandbox stopped
  } finally {
    btn.disabled = false;
    btn.textContent = t(btn.dataset.i18n || 'connect.generate');
    fillText(pane);
  }
}

/* After a revoke or a host-IP change every command on screen is stale: clear
   it instead of silently minting a fresh token. */
document.body.addEventListener('sandbox-refresh', resetConnectPane);

/* Copy buttons that live inside swapped fragments (MCP steps). */
document.body.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-copy]');
  if (!btn) return;
  const target = document.querySelector(btn.getAttribute('data-copy'));
  if (!target) return;
  const ok = await copyText(target.textContent);
  const original = btn.textContent;
  btn.textContent = t(ok ? 'connect.copied' : 'connect.copyFail');
  setTimeout(() => { btn.textContent = original; }, 2000);
});

/* --- init --- */

// htmx 4 dropped includeIndicatorStyles (no styles are injected anymore).
htmx.config.noSwap = [204, 304, '4xx', '5xx']; // keep JSON error bodies out of the fragments


/* --- access tokens: create (expiry picker), list refresh, per-token revoke --- */

document.body.addEventListener('change', (e) => {
  if (e.target.id === 'token-expiry') {
    const date = document.getElementById('token-date');
    date.classList.toggle('hidden', e.target.value !== 'custom');
    date.min = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
  }
});

document.body.addEventListener('click', async (e) => {
  const btn = e.target.closest('#token-create');
  if (!btn || btn.disabled) return;
  const out = document.getElementById('token-new');
  const msg = document.getElementById('token-msg');
  const label = document.getElementById('token-label').value.trim();
  const sel = document.getElementById('token-expiry').value;
  const day = document.getElementById('token-date').value;
  // A chosen date means "usable through that day" on the owner's clock.
  const expires = sel === 'custom' ? (day ? new Date(`${day}T23:59:59`).toISOString() : '') : sel;
  if (!label) { msg.textContent = t('tokens.needLabel'); document.getElementById('token-label').focus(); return; }
  if (!/^[A-Za-z0-9-]{1,32}$/.test(label)) { msg.textContent = t('tokens.badLabel'); document.getElementById('token-label').focus(); return; }
  if (sel === 'custom' && !expires) { msg.textContent = t('tokens.needDate'); return; }
  if (sel === 'forever') {
    const ok = await Alpine.store('confirm').ask(t('tokens.foreverTitle'), t('tokens.foreverText'));
    if (!ok) return;
  }
  btn.disabled = true;
  msg.textContent = '';
  try {
    const res = await fetch('/api/tokens', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label, expires }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) { msg.textContent = body.message || t('error.generic'); return; }
    // The full token is shown exactly once, right here.
    out.innerHTML = renderNewToken(body);
    fillText(out);
    refreshTokenList();
  } catch {
    msg.textContent = t('error.offline');
  } finally {
    btn.disabled = false;
  }
});

/* The server's JSON is turned into the same markup the fragments.tmpl uses,
   so the copy + i18n helpers work unchanged. */
window.renderNewToken = (b) => {
  const esc = (x) => x.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<div class="font-sans whitespace-normal w-full">
<p class="m-0 mb-1 text-xs font-semibold text-slate-600 dark:text-slate-300" data-i18n="tokens.once"></p>
<pre id="new-token" class="m-0 p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 font-mono text-sm whitespace-pre-wrap break-all select-all cursor-pointer">${esc(b.token)}</pre>
<p class="m-0 mt-3 mb-1 text-xs font-semibold text-slate-600 dark:text-slate-300" data-i18n="tokens.setupOnce"></p>
<pre id="new-token-setup" class="m-0 p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all select-all">${esc(b.setup)}</pre>
${copyButton()}
<details class="mt-3">
  <summary class="text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer select-none" data-i18n="tokens.configJson"></summary>
  <pre class="m-0 mt-1 p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all select-all">${esc(b.config || '')}</pre>
  ${copyButton()}
</details>
<button type="button" class="mt-3 px-2.5 py-1 rounded-md text-xs font-semibold border border-slate-300 dark:border-slate-600 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer"
  onclick="this.closest('#token-new').innerHTML = ''" data-i18n="tokens.done"></button>
</div>`;
};

/* Copy button for the <pre> right before it. */
const copyButton = () => `<button type="button" class="mt-1.5 px-2.5 py-1 rounded-md text-xs font-semibold border border-blue-600 text-blue-600 dark:text-blue-400 hover:bg-blue-600 hover:text-white cursor-pointer"
  onclick="copyText(this.previousElementSibling.textContent).then(ok => { this.textContent = ok ? t('connect.copied') : t('connect.copyFail'); setTimeout(() => this.textContent = t('connect.copy'), 2000); })" data-i18n="connect.copy"></button>`;

/* Re-fetch the token list now instead of waiting for the 10 s poll. */
const refreshTokenList = () => htmx.ajax('GET', '/api/tokens', { target: '#token-list', swap: 'innerHTML' });


/* Per-token revoke: confirm, then refresh the list. */
document.body.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-revoke-token]');
  if (!btn) return;
  const label = btn.getAttribute('data-revoke-token');
  const ok = await Alpine.store('confirm').ask(`${t('tokens.revokeTitle')} — ${label}`, t('tokens.revokeText'));
  if (!ok) return;
  await fetch('/api/tokens?label=' + encodeURIComponent(label), { method: 'DELETE' });
  refreshTokenList();
});

/* Polls failing (sandbox stopped, network gone) → say so instead of showing
   stale "running" tiles; the first successful request hides it again. */
// htmx 4 collapses the network-error events into one htmx:error.
document.body.addEventListener('htmx:error', () => { document.getElementById('conn-lost').hidden = false; });
document.body.addEventListener('htmx:after:request', (e) => {
  // htmx 4 has no detail.successful; ctx.status is a state string ("issuing")
  // and ctx.response is a plain {status, …} object, not a fetch Response.
  const resp = e.detail.ctx && e.detail.ctx.response;
  if (resp && resp.status && resp.status < 400) document.getElementById('conn-lost').hidden = true;
});

/* Enter in the access-token fields creates the token, like a form submit. */
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || e.isComposing) return;
  if (!e.target.closest('#token-label, #token-expiry, #token-date')) return;
  e.preventDefault();
  document.getElementById('token-create').click();
});

/* Logs/stats panels load when their <details> opens. The native toggle event
   does not bubble, so this listens in the capture phase; htmx's own
   toggle[...] trigger spec is not used (it does not bind on injected rows). */
document.body.addEventListener('toggle', (e) => {
  const d = e.target;
  if (d.tagName !== 'DETAILS' || !d.open || !d.dataset.panelUrl) return;
  const box = d.querySelector('.ct-logs, .ct-stats');
  if (!box) return;
  htmx.ajax('GET', d.dataset.panelUrl, { target: box, swap: 'innerHTML' });
}, true);
