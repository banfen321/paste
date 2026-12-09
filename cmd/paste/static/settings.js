'use strict';
// Settings dialog: the account sections (<details> elements that app.js and devices.js already drive) are shown one
// at a time, chosen from a side list. Selecting a section opens it, which fires the same lazy loaders as before.
(function () {
  const $ = id => document.getElementById(id);
  const dlg = $('settings'), nav = $('setNav');
  const secs = Array.from(nav.querySelectorAll('button')).map(b => ({ b, d: $(b.dataset.tab) }));

  function show(id) {
    for (const { b, d } of secs) {
      const on = b.dataset.tab === id;
      b.classList.toggle('on', on);
      b.setAttribute('aria-current', on ? 'true' : 'false');
      d.classList.toggle('cur', on);
      d.open = on;
    }
    try { sessionStorage.setItem('paste.settings', id); } catch { /* private mode */ }
  }

  function openSettings(id) {
    for (const { b, d } of secs) b.hidden = d.hidden; // passkeys / SSO appear only when the server offers them
    const want = id || (() => { try { return sessionStorage.getItem('paste.settings'); } catch { return null; } })();
    const first = secs.find(s => !s.b.hidden && (!want || s.b.dataset.tab === want)) || secs.find(s => !s.b.hidden);
    if (!dlg.open) dlg.showModal();
    show(first.b.dataset.tab);
  }

  nav.addEventListener('click', e => { const b = e.target.closest('button[data-tab]'); if (b) show(b.dataset.tab); });
  $('setBtn').addEventListener('click', () => openSettings());
  $('setClose').addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', e => { if (e.target === dlg) dlg.close(); }); // click on the backdrop
  dlg.addEventListener('close', () => { if (typeof devicesBoot === 'function') devicesBoot(); }); // device set up or changed: refresh locks and previews
  window.openSettings = openSettings;
  // coming back from the SSO linking redirect: show that section
  if (!$('oidc').hidden && $('oidc').open) openSettings('oidc');
})();

// Composer modes: one choice (save / share link / send to a user) drives the two checkboxes the send code reads.
(function () {
  const $ = id => document.getElementById(id);
  const HINT = {
    save: 'Saved to your account. Only you can see it.',
    link: 'Creates a link anyone can open. The key stays in the link and never reaches the server.',
    user: 'End-to-end encrypted and signed; only the recipient’s devices can read it.',
  };
  const LABEL = { save: 'Save text', link: 'Create link', user: 'Send text' };
  const btns = Array.from(document.querySelectorAll('.modes [data-mode]'));
  function setMode(m) {
    for (const b of btns) { const on = b.dataset.mode === m; b.classList.toggle('on', on); b.setAttribute('aria-checked', on ? 'true' : 'false'); }
    $('asLink').checked = m === 'link'; $('asLink').dispatchEvent(new Event('change'));
    $('toUser').checked = m === 'user'; $('toUser').dispatchEvent(new Event('change'));
    $('modeHint').textContent = HINT[m];
    $('sendText').textContent = LABEL[m];
    $('more').hidden = m !== 'save';
    if (m === 'user') $('toName').focus();
  }
  for (const b of btns) b.addEventListener('click', () => setMode(b.dataset.mode));
  setMode('save');
})();

// Users (administrators only): the list of accounts and one-time invitations.
(function () {
  const $ = id => document.getElementById(id), d = $('users');
  const day = ts => new Date(ts * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  async function load() {
    const r = await api('/api/admin/overview'); if (!r.ok) { $('uErr').textContent = await errText(r); return; }
    const o = await r.json(), ul = $('uList'), il = $('iList');
    ul.replaceChildren(...o.users.map(u => el('li', {}, el('span', {}, el('b', { textContent: u.name }), ' ', el('span', { class: 'tmeta', textContent: (u.admin ? 'administrator · ' : '') + 'since ' + day(u.created) })))));
    il.replaceChildren(...o.invites.map(i => el('li', {}, el('span', {}, el('b', { textContent: i.name }), ' ', el('span', { class: 'tmeta', textContent: 'expires ' + day(i.expires) })),
      btn('Revoke', async () => { await api('/api/admin/invites/' + i.id, { method: 'DELETE' }); load(); }, 'danger'))));
    if (!o.invites.length) il.replaceChildren(el('li', { class: 'muted', textContent: 'none' }));
  }
  d.addEventListener('toggle', () => { if (d.open) load(); });
  $('uInvite').onclick = async () => {
    $('uErr').textContent = ''; $('uNew').hidden = true;
    const r = await api('/api/admin/invites', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: $('uName').value, code: $('uCode').value.replace(/\s/g, '') }) });
    if (!r.ok) { $('uErr').textContent = await errText(r); return; }
    const j = await r.json();
    $('uLink').textContent = location.origin + '/invite.html#' + j.token; $('uNew').hidden = false;
    $('uName').value = ''; $('uCode').value = ''; load();
  };
  $('uCopy').onclick = async () => { await navigator.clipboard.writeText($('uLink').textContent); $('uCopy').textContent = 'Copied'; setTimeout(() => { $('uCopy').textContent = 'Copy link'; }, 1500); };
})();
