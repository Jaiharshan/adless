"use strict";
// Adless dashboard. Served from our own origin so a strict CSP (script-src 'self')
// can forbid inline scripts — which neutralises any markup injected through a
// crafted domain name in the query log. All UI events use delegation, not inline
// handlers, for the same reason.

const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"'`]/g,
  c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
// Display a domain safely: strip control/non-ASCII bytes (DNS labels are raw),
// then HTML-escape. Belt-and-braces on top of the CSP.
const dshow = d => esc(String(d == null ? '' : d).replace(/[^\x20-\x7e]/g, '\uFFFD'));
const fmt = n => (Number(n) || 0).toLocaleString();
const pill = t => `<span class="pill">${esc(t)}</span>`;
const fmtTime = ms => new Date(ms).toLocaleTimeString();

// api() is for authenticated dashboard calls: a 401 means the session ended, so
// bounce to the login screen.
async function api(path, opts) {
  const o = Object.assign({}, opts);
  if (o.body) o.headers = Object.assign({ 'Content-Type': 'application/json' }, o.headers || {});
  const r = await fetch(path, o);
  if (r.status === 401) { showLogin(); throw new Error('unauthorized'); }
  if (!r.ok) throw new Error((await r.text()).trim() || ('HTTP ' + r.status));
  const t = await r.text();
  return t ? JSON.parse(t) : null;
}
// postJSON is for the auth forms: it surfaces the server's error text instead of
// redirecting on 401.
async function postJSON(path, obj) {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj) });
  if (!r.ok) { const e = new Error((await r.text()).trim() || ('HTTP ' + r.status)); e.status = r.status; throw e; }
  const t = await r.text();
  return t ? JSON.parse(t) : null;
}

/* ----------------------------- auth views ----------------------------- */

let authMode = 'login';
let polling = [];
function stopPolling() { polling.forEach(clearInterval); polling = []; }

function tlsNote(secure) {
  const el = $('au_tls');
  if (secure) { el.textContent = '🔒 Encrypted connection (HTTPS)'; el.className = 'tls ok'; }
  else { el.textContent = 'Served over HTTP — use only on a trusted network.'; el.className = 'tls muted'; }
}

function showAuth() { stopPolling(); $('app').style.display = 'none'; $('auth').style.display = 'flex'; }

function showSetup() {
  authMode = 'setup'; showAuth();
  $('authtitle').textContent = 'Create admin account';
  $('authhint').textContent = 'First run — set a username and password to protect the dashboard.';
  $('au_confirm_l').style.display = '';
  $('au_submit').textContent = 'Create account';
  $('au_pass').setAttribute('autocomplete', 'new-password');
  $('au_err').textContent = '';
  setTimeout(() => $('au_user').focus(), 60);
}

function showLogin() {
  authMode = 'login'; showAuth();
  $('authtitle').textContent = 'Sign in';
  $('authhint').textContent = 'Enter your admin credentials.';
  $('au_confirm_l').style.display = 'none';
  $('au_submit').textContent = 'Sign in';
  $('au_pass').setAttribute('autocomplete', 'current-password');
  $('au_err').textContent = '';
  setTimeout(() => $('au_user').focus(), 60);
}

async function submitAuth(e) {
  e.preventDefault();
  const user = $('au_user').value.trim(), pass = $('au_pass').value, err = $('au_err');
  err.textContent = '';
  if (!user || !pass) { err.textContent = 'Enter a username and password.'; return; }
  try {
    if (authMode === 'setup') {
      if (pass.length < 8) { err.textContent = 'Password must be at least 8 characters.'; return; }
      if (pass !== $('au_confirm').value) { err.textContent = 'Passwords do not match.'; return; }
      await postJSON('/api/auth/setup', { user, pass });
    } else {
      await postJSON('/api/auth/login', { user, pass });
    }
    $('au_pass').value = ''; if ($('au_confirm')) $('au_confirm').value = '';
    startApp();
  } catch (ex) { err.textContent = ex.message || 'Failed.'; }
}

async function doLogout() {
  try { await postJSON('/api/auth/logout', {}); } catch (e) { /* ignore */ }
  showLogin();
}

async function boot() {
  let st;
  try { st = await (await fetch('/api/auth/status')).json(); }
  catch (e) { setTimeout(boot, 1500); return; }
  tlsNote(st.secure);
  if (!st.configured) showSetup();
  else if (!st.authed) showLogin();
  else startApp();
}

function startApp() {
  $('auth').style.display = 'none';
  $('app').style.display = '';
  loadState(); loadLog(); loadAI();
  stopPolling();
  polling = [setInterval(loadState, 2000), setInterval(loadLog, 3000), setInterval(loadAI, 5000)];
}

/* ----------------------------- dashboard ------------------------------ */

async function loadState() {
  try {
    const s = await api('/api/state'); const st = s.stats, cfg = s.config;
    $('ver').textContent = 'v' + s.version;
    $('s_total').textContent = fmt(st.total);
    $('s_blocked').textContent = fmt(st.blocked);
    $('s_pct').textContent = (st.block_pct || 0) + '% of queries';
    $('s_allowed').textContent = fmt(st.allowed);
    $('s_cached').textContent = fmt(st.cached);
    $('s_rules').textContent = fmt(s.filter.rules);
    $('s_ai').textContent = fmt(st.ai_blocked);
    $('s_aisub').textContent = fmt(st.ai_flagged) + ' flagged';
    $('protswitch').checked = !!cfg.enabled;
    $('pstate').textContent = cfg.enabled ? 'Protection on' : 'Protection paused';
    $('psub').textContent = cfg.enabled ? 'Filtering all queries' : 'Everything passing through';
    bars($('topblocked'), st.top_blocked || [], true);
    bars($('topclients'), st.top_clients || [], false);
    chips('ublock', cfg.user_block || [], 'block');
    chips('uallow', cfg.user_allow || [], 'allow');
    renderLists(s.filter.lists || []);
    const loaded = s.filter.loaded_at ? new Date(s.filter.loaded_at * 1000).toLocaleString() : 'not yet';
    $('server').innerHTML = pill('DNS ' + cfg.dns_listen) + pill('Mode: ' + cfg.block_mode) +
      pill('Refresh every ' + cfg.refresh_hours + 'h') + pill('Lists loaded: ' + loaded) +
      (cfg.upstreams || []).map(u => pill('↑ ' + u)).join('');
  } catch (e) { /* 401 handled in api() */ }
}

function bars(el, items, red) {
  const top = items[0] ? items[0].count : 1;
  el.innerHTML = items.length ? items.map(it =>
    `<div class="bar ${red ? 'red' : ''}"><span class="name" title="${dshow(it.name)}">${dshow(it.name)}</span>` +
    `<span class="meter"><span class="fill" style="width:${Math.max(4, it.count * 100 / top)}%"></span></span>` +
    `<span class="c">${fmt(it.count)}</span></div>`).join('')
    : '<div class="muted">No data yet.</div>';
}

function chips(id, arr, kind) {
  $(id).innerHTML = arr.length ? arr.map(d =>
    `<span class="chip ${kind === 'allow' ? 'allow' : ''}"><b>${dshow(d)}</b>` +
    `<button class="x" data-action="rule-remove" data-kind="${kind}" data-domain="${esc(d)}">×</button></span>`).join('')
    : '<span class="muted sub">none</span>';
}

function renderLists(lists) {
  const order = [], byG = {};
  lists.forEach(l => { const g = l.group || 'Other'; if (!byG[g]) { byG[g] = []; order.push(g); } byG[g].push(l); });
  let html = `<div class="lists-sum">${lists.filter(l => l.enabled).length} of ${lists.length} lists enabled</div>`;
  for (const g of order) {
    const arr = byG[g], gon = arr.filter(l => l.enabled).length;
    html += `<div class="grouphdr"><span>${esc(g)}</span><span class="cnt">${gon}/${arr.length} on</span></div>`;
    html += arr.map(l =>
      `<div class="listrow"><div class="meta"><b>${esc(l.name)}</b>` +
      `<div class="d" title="${esc(l.url)}">${esc(l.desc || '')}</div></div>` +
      `<label class="mini"><input type="checkbox" ${l.enabled ? 'checked' : ''} data-action="list-toggle" data-name="${esc(l.name)}">` +
      `<span class="t"></span><span class="k"></span></label></div>`).join('');
  }
  $('lists').innerHTML = html;
}

async function loadLog() {
  try {
    const rows = await api('/api/querylog?n=120');
    $('log').innerHTML = rows.map(r => {
      const sc = r.score ? ` ${Math.round(r.score * 100)}%` : '';
      const tag = r.blocked ? (r.ai ? `<span class="tag ai">AI blocked${sc}</span>` : '<span class="tag b">blocked</span>')
        : r.flagged ? `<span class="tag f">AI flag${sc}</span>`
          : r.cached ? '<span class="tag c">cached</span>' : '<span class="tag a">allowed</span>';
      const teach = (r.blocked || r.flagged)
        ? `<button class="teach" data-action="teach" data-domain="${esc(r.domain)}" data-bad="0" title="This is safe — the AI was wrong">safe?</button>`
        : `<button class="teach" data-action="teach" data-domain="${esc(r.domain)}" data-bad="1" title="This is an ad / threat">bad?</button>`;
      return `<tr><td>${fmtTime(r.time)}</td><td class="dom" title="${dshow(r.domain)}">${dshow(r.domain)}</td>` +
        `<td>${esc(r.type)}</td><td>${esc(r.client)}</td><td style="white-space:nowrap">${tag}${teach}</td></tr>`;
    }).join('');
  } catch (e) { }
}

/* ------------------------------- AI ----------------------------------- */

let aiMetrics = null;
const pct = x => (x == null ? '–' : (Math.round(x * 1000) / 10) + '%');
const aiStat = (k, v) => `<div class="aistat"><span>${esc(k)}</span><span class="v">${esc(v)}</span></div>`;
function nearestPoint(thr) {
  if (!aiMetrics || !aiMetrics.points) return null;
  let best = null, nd = 1e9;
  for (const p of aiMetrics.points) { const d = Math.abs(p.threshold - thr); if (d < nd) { nd = d; best = p; } }
  return best;
}

function renderAI(a) {
  $('ai_ready').textContent = a.ready ? 'model loaded' : 'no model';
  $('ai_enabled').checked = !!a.enabled;
  $('ai_thr').value = a.threshold;
  $('ai_thrval').textContent = Math.round(a.threshold * 1000) / 10 + '%';
  $('mode_flag').classList.toggle('on', a.mode === 'flag');
  $('mode_block').classList.toggle('on', a.mode === 'block');
  $('ai_learn').checked = !!a.learn;
  $('ai_auto').checked = !!a.autotrain;
  if (document.activeElement !== $('ai_days')) $('ai_days').value = a.train_days || 7;
  $('ai_fb').textContent = `${fmt(a.feedback)} things taught`;
  const last = $('ai_last');
  if (a.training) { last.style.display = ''; last.textContent = 'retraining…'; }
  else if (a.last_train) { last.style.display = ''; last.textContent = a.last_train; }
  else last.style.display = 'none';
  const rb = $('ai_retrain'); rb.disabled = !!a.training; rb.textContent = a.training ? 'Retraining…' : 'Retrain now';
  const m = a.metrics; aiMetrics = m;
  if (m) {
    const p = nearestPoint(a.threshold);
    $('ai_metrics').innerHTML =
      aiStat('Model AUC', (m.auc != null ? m.auc : '–')) +
      aiStat('Precision at this confidence', p ? pct(p.precision) : '–') +
      aiStat('Catches (recall)', p ? pct(p.recall) : '–') +
      aiStat('False positives', p ? pct(p.false_positive_rate) : '–') +
      aiStat('Trained on', fmt(m.positives) + ' bad + ' + fmt(m.negatives) + ' good') +
      aiStat('Never-block whitelist', fmt(m.benign_list_size) + ' top sites') +
      aiStat('Trained at', m.trained_at ? new Date(m.trained_at).toLocaleString() : '–');
  } else {
    $('ai_metrics').innerHTML = '<div class="muted">No model metrics.</div>';
  }
}

async function loadAI() { try { renderAI(await api('/api/ai')); } catch (e) { } }
async function setAI(patch) { try { renderAI(await api('/api/ai', { method: 'POST', body: JSON.stringify(patch) })); } catch (e) { } loadState(); }
async function teachAI(domain, bad) {
  try { await api('/api/ai/feedback', { method: 'POST', body: JSON.stringify({ domain, bad }) }); } catch (e) { alert(e.message); }
  loadAI(); loadLog(); loadState();
}
async function retrainAI() {
  const b = $('ai_retrain'); b.disabled = true; b.textContent = 'Retraining…';
  try { await api('/api/ai/retrain', { method: 'POST' }); } catch (e) { }
  const poll = setInterval(async () => { try { const a = await api('/api/ai'); renderAI(a); if (!a.training) clearInterval(poll); } catch (e) { clearInterval(poll); } }, 2000);
}

/* ---------------------------- rules / lists --------------------------- */

async function rule(action, kind, domain) {
  try { await api('/api/rules', { method: 'POST', body: JSON.stringify({ action, kind, domain }) }); }
  catch (e) { if (e.message !== 'unauthorized') alert(e.message); }
  loadState();
}
function addRule(kind) { const v = $('rdom').value.trim(); if (!v) return; $('rdom').value = ''; rule('add', kind, v); }
async function toggleList(name, enabled) {
  try { await api('/api/lists', { method: 'POST', body: JSON.stringify({ action: 'toggle', name, enabled }) }); } catch (e) { }
  loadState();
}
async function refreshLists(btn) {
  btn.textContent = 'Updating…'; btn.disabled = true;
  try { await api('/api/lists', { method: 'POST', body: JSON.stringify({ action: 'refresh' }) }); } catch (e) { }
  setTimeout(() => { btn.textContent = 'Update now'; btn.disabled = false; loadState(); }, 4000);
}
async function toggleProtection() { try { await api('/api/toggle', { method: 'POST' }); } catch (e) { } loadState(); }

/* --------------------------- event wiring ----------------------------- */

document.addEventListener('click', e => {
  const el = e.target.closest('[data-action]'); if (!el) return;
  switch (el.getAttribute('data-action')) {
    case 'logout': doLogout(); break;
    case 'ai-mode': setAI({ mode: el.getAttribute('data-mode') }); break;
    case 'ai-retrain': retrainAI(); break;
    case 'rule-add': addRule(el.getAttribute('data-kind')); break;
    case 'rule-remove': rule('remove', el.getAttribute('data-kind'), el.getAttribute('data-domain')); break;
    case 'lists-refresh': refreshLists(el); break;
    case 'teach': teachAI(el.getAttribute('data-domain'), el.getAttribute('data-bad') === '1'); break;
  }
});
document.addEventListener('change', e => {
  const el = e.target.closest('[data-action]'); if (!el) return;
  switch (el.getAttribute('data-action')) {
    case 'toggle-protection': toggleProtection(); break;
    case 'ai-enable': setAI({ enabled: el.checked }); break;
    case 'ai-learn': setAI({ learn: el.checked }); break;
    case 'ai-auto': setAI({ autotrain: el.checked }); break;
    case 'ai-days': setAI({ train_days: parseInt(el.value) || 7 }); break;
    case 'ai-thr': setAI({ threshold: parseFloat(el.value) }); break;
    case 'list-toggle': toggleList(el.getAttribute('data-name'), el.checked); break;
  }
});
document.addEventListener('input', e => {
  const el = e.target.closest('[data-action]'); if (!el) return;
  if (el.getAttribute('data-action') === 'ai-thr') $('ai_thrval').textContent = Math.round(el.value * 1000) / 10 + '%';
});
document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target && e.target.id === 'rdom') { e.preventDefault(); addRule('block'); }
});

$('authform').addEventListener('submit', submitAuth);
boot();
