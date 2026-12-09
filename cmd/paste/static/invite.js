'use strict';
// Invitation page: the token is in the URL fragment (never sent as part of a request line or logged), the password is
// chosen here, and the account exists only after the authenticator code is proven.
const $ = id => document.getElementById(id);
const token = decodeURIComponent(location.hash.slice(1));
history.replaceState(null, '', location.pathname); // keep the token out of the address bar and history
const err = t => { $('iErr').textContent = t || ''; };
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Paste': '1' }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'failed (' + r.status + ')');
  return j;
}
if (!token) { err('This invitation link is incomplete.'); } else { $('invPass').hidden = false; }
$('invPass').onsubmit = async e => {
  e.preventDefault(); err('');
  try {
    const j = await post('/api/invite/start', { token, password: $('iPass').value });
    $('iPass').value = ''; $('invTitle').textContent = 'Join as ' + j.name;
    $('iUri').href = j.uri; $('iSecret').textContent = j.secret;
    $('invPass').hidden = true; $('invTotp').hidden = false;
  } catch (x) { err(x.message); }
};
$('invTotp').onsubmit = async e => {
  e.preventDefault(); err('');
  try {
    const j = await post('/api/invite/finish', { token, code: $('iCode').value.replace(/\s/g, '') });
    $('iCodes').textContent = j.codes.join('\n');
    $('invTotp').hidden = true; $('invDone').hidden = false;
  } catch (x) { err(x.message); }
};
