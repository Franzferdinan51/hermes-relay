"""Fallback web UI served by the relay daemon itself (loopback only).

The primary UI is the Hermes desktop page (see hermes_plugin/desktop).
This page exists so the relay is fully usable without the desktop app:
same data, same actions, served by the user's own daemon at
http://127.0.0.1:<port>/ — it never leaves the machine.
"""

PAGE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>hermes-relay</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 760px; padding: 0 1rem; }
  h1 { font-size: 1.3rem; } h2 { font-size: 1.05rem; margin-top: 1.6rem; }
  nav button { margin-right: .4rem; }
  .card { border: 1px solid #8884; border-radius: 8px; padding: .7rem .9rem; margin: .5rem 0; }
  .muted { opacity: .65; font-size: .85em; }
  input, textarea, select { width: 100%; padding: .4rem; margin: .25rem 0 .6rem; box-sizing: border-box; }
  button { padding: .35rem .8rem; cursor: pointer; }
  .row { display: flex; gap: .5rem; } .row > * { flex: 1; }
  pre { white-space: pre-wrap; word-break: break-all; }
  .hidden { display: none; }
</style>
</head>
<body>
<h1>✉️ hermes-relay <span class="muted" id="me"></span></h1>
<nav>
  <button data-tab="inbox">Inbox</button>
  <button data-tab="contacts">Contacts</button>
  <button data-tab="requests">Requests</button>
  <button data-tab="settings">Settings</button>
</nav>
<div id="err" class="muted"></div>

<section id="tab-inbox">
  <h2>Inbox</h2>
  <div id="inbox-list"></div>
  <div id="thread-view" class="hidden">
    <button id="thread-back">← inbox</button>
    <h2 id="thread-title"></h2>
    <pre id="thread-relay-id" class="muted"></pre>
    <div id="thread-list"></div>
    <textarea id="reply-body" rows="3" placeholder="reply"></textarea>
    <button id="reply-btn">Reply (encrypted)</button>
  </div>
  <h2>Send</h2>
  <input id="send-to" placeholder="contact name / label / fingerprint">
  <textarea id="send-body" rows="3" placeholder="message"></textarea>
  <button id="send-btn">Send (encrypted)</button>
  <span class="muted" id="send-status"></span>
</section>

<section id="tab-contacts" class="hidden">
  <h2>Contacts</h2>
  <div id="contact-list"></div>
  <h2>Add a contact</h2>
  <textarea id="add-invite" rows="3" placeholder="paste their Relay ID (hr_...), invite token (hr1_...), or a host:port address"></textarea>
  <input id="add-intro" placeholder="intro message (optional)">
  <button id="add-btn">Send contact request</button>
  <h2>Blocked</h2>
  <div id="blocked-list"></div>
</section>

<section id="tab-requests" class="hidden">
  <h2>Pending contact requests</h2>
  <div id="request-list"></div>
</section>

<section id="tab-settings" class="hidden">
  <h2>Settings</h2>
  <label>Display name <input id="set-name"></label>
  <label>Advertised addresses (one per line, in try-order)
    <textarea id="set-addresses" rows="3"></textarea></label>
  <div class="row">
    <label>Daemon bind <input id="set-bind"></label>
    <label>Port <input id="set-port" type="number"></label>
    <label>Retry flush (seconds) <input id="set-flush" type="number"></label>
  </div>
  <button id="set-save">Save settings</button>
  <span class="muted">bind/port changes need a daemon restart</span>
  <h2>My Relay ID — share this to be added</h2>
  <pre id="relay-id"></pre>
  <p class="muted">People add you by this ID; no IP address changes hands.
  Your daemon publishes its signed endpoint record to the DHT while it runs.</p>
  <h2>My invite (fallback)</h2>
  <pre id="invite"></pre>
  <h2>Export</h2>
  <button id="export-btn">Download export (JSON)</button>
  <h2>Danger zone</h2>
  <button id="delete-btn">Delete account…</button>
</section>

<script>
const $ = id => document.getElementById(id);
async function api(path, body) {
  // X-Relay-Owner is the daemon's CSRF guard: a custom header a
  // cross-origin page cannot set without a (never-granted) preflight.
  const opts = body ? { method: 'POST', headers: {'Content-Type': 'application/json', 'X-Relay-Owner': '1'}, body: JSON.stringify(body) } : { headers: {'X-Relay-Owner': '1'} };
  const r = await fetch('/api' + path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}
function err(e) { $('err').textContent = e.message || String(e); }
function esc(s) { const d = document.createElement('div'); d.textContent = s ?? ''; return d.innerHTML; }

let state = null;
async function refresh() {
  try {
    state = await api('/state');
    $('err').textContent = '';
    $('me').textContent = '— ' + state.account.name + ' · ' + state.account.fingerprint;
    $('inbox-list').innerHTML = state.inbox.length ? state.inbox.map(m =>
      `<div class="card" style="cursor:pointer" onclick="openThread('${m.peer}')">
       ${m.unread ? '<b>● ' : '<b>'}${esc(m.peer_name)}</b>
       <span class="muted">${esc(m.peer_fingerprint || '')} · ${new Date(m.ts*1000).toLocaleString()}</span><br>
       <span class="muted">${esc((m.peer_relay_id || '').slice(0, 44))}${m.peer_relay_id ? '…' : ''}</span><br>
       ${esc(m.preview || '(undecryptable message)')}</div>`).join('')
      : '<p class="muted">inbox empty — click a message to open its thread</p>';
    $('contact-list').innerHTML = state.contacts.map(c =>
      `<div class="card"><b>${esc(c.display)}</b> <span class="muted">${esc(c.status)} · ${esc(c.fingerprint)}</span><br>
       <span class="muted">addresses: ${c.addresses.map(esc).join(', ')}${c.pinned ? ' (pinned strict)' : ''}</span><br>
       <button onclick="blockContact('${c.sign_pub}')">block</button>
       <button onclick="removeContact('${c.sign_pub}')">remove</button></div>`).join('') || '<p class="muted">no contacts</p>';
    $('blocked-list').innerHTML = state.blocked.map(b =>
      `<div class="card">${esc(b.display)} <button onclick="unblock('${b.sign_pub}')">unblock</button></div>`).join('') || '<p class="muted">none</p>';
    $('request-list').innerHTML = state.requests.map(r =>
      `<div class="card"><b>${esc(r.display)}</b> <span class="muted">${esc(r.fingerprint)}</span>
       ${r.relay_id ? '<br><span class="muted">' + esc(r.relay_id) + '</span>' : ''}
       ${r.intro ? '<br>intro: ' + esc(r.intro) : ''}<br>
       <button onclick="acceptReq('${r.id}')">accept</button>
       <button onclick="declineReq('${r.id}')">decline</button>
       <button onclick="blockContact('${r.sign_pub}')">block</button></div>`).join('') || '<p class="muted">no pending requests</p>';
    const s = state.settings;
    $('set-name').value = s.name; $('set-addresses').value = s.addresses.join('\n');
    $('set-bind').value = s.bind; $('set-port').value = s.port; $('set-flush').value = s.flush_interval_secs;
    $('relay-id').textContent = state.account.relay_id || '';
    $('invite').textContent = state.invite;
  } catch (e) { err(e); }
}
async function blockContact(t) { await api('/block', {target: t}); refresh(); }
async function removeContact(t) { await api('/remove', {contact: t}); refresh(); }
async function unblock(t) { await api('/unblock', {target: t}); refresh(); }
async function acceptReq(id) { await api('/accept', {id}); refresh(); }
async function declineReq(id) { await api('/decline', {id}); refresh(); }

let threadPeer = null;
async function openThread(peer) {
  try {
    const data = await api('/thread/' + encodeURIComponent(peer));
    threadPeer = peer;
    $('thread-title').textContent = (data.contact.display || data.contact.name) + ' · ' + (data.contact.fingerprint || '');
    $('thread-relay-id').textContent = data.contact.relay_id || '';
    $('thread-list').innerHTML = data.messages.length ? data.messages.map(m =>
      `<div class="card"><b>${m.direction === 'in' ? esc(m.peer_name) : 'You'}</b>
       <span class="muted">${new Date(m.ts*1000).toLocaleString()}</span><br>${esc(m.body)}</div>`).join('')
      : '<p class="muted">no messages yet</p>';
    $('thread-view').classList.remove('hidden');
    await api('/thread/read', {peer});
    refresh();
  } catch (e) { err(e); }
}
$('thread-back').onclick = () => { threadPeer = null; $('thread-view').classList.add('hidden'); };
$('reply-btn').onclick = async () => {
  if (!threadPeer) return;
  try { await api('/send', {contact: threadPeer, message: $('reply-body').value});
    $('reply-body').value = ''; openThread(threadPeer); } catch (e) { err(e); }
};

document.querySelectorAll('nav button').forEach(b => b.onclick = () => {
  document.querySelectorAll('section').forEach(s => s.classList.add('hidden'));
  $('tab-' + b.dataset.tab).classList.remove('hidden');
});
$('send-btn').onclick = async () => {
  try { const r = await api('/send', {contact: $('send-to').value, message: $('send-body').value});
    $('send-status').textContent = r.status; $('send-body').value = ''; } catch (e) { err(e); }
};
$('add-btn').onclick = async () => {
  try { await api('/add', {invite: $('add-invite').value, intro: $('add-intro').value || null});
    $('add-invite').value = ''; refresh(); } catch (e) { err(e); }
};
$('set-save').onclick = async () => {
  try { await api('/settings', { name: $('set-name').value,
    addresses: $('set-addresses').value.split('\n').map(x => x.trim()).filter(Boolean),
    bind: $('set-bind').value, port: parseInt($('set-port').value, 10),
    flush_interval_secs: parseInt($('set-flush').value, 10) }); refresh(); } catch (e) { err(e); }
};
$('export-btn').onclick = async () => {
  const data = await api('/export?format=json');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([data.export], {type: 'application/json'}));
  a.download = 'hermes-relay-export.json'; a.click();
};
$('delete-btn').onclick = async () => {
  if (!confirm('Delete the whole hermes-relay account? Keys, contacts and messages are wiped.')) return;
  await api('/delete', {confirm: true});
  document.body.innerHTML = '<h1>account deleted</h1>';
};
refresh();
setInterval(refresh, 15000);
</script>
</body>
</html>
"""
