// Server-rendered HTML, no JavaScript and no inline styles: the Content-Security-Policy
// set by nginx (default-src 'none') can then forbid every script. Every value
// that comes from the user or the database goes through esc().
'use strict';

const esc = (v) => String(v ?? '').replace(/[&<>"'`=]/g, (c) => `&#${c.charCodeAt(0)};`);

const page = (title, body, user) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} - CC Lab</title><link rel="stylesheet" href="/static/style.css"></head>
<body><header><strong>CC Lab news</strong>${user ? `
<form method="post" action="/logout" class="right"><input type="hidden" name="csrf" value="${esc(user.csrf)}">
${esc(user.username)} (${esc(user.role)}) <button>Log out</button></form>` : ''}</header>
<main>${body}</main></body></html>`;

const login = (csrf, error) => page('Log in', `
<h1>Log in</h1>
${error ? `<p class="error">${esc(error)}</p>` : ''}
<form method="post" action="/login" autocomplete="off">
<input type="hidden" name="csrf" value="${esc(csrf)}">
<label>Username <input name="username" required maxlength="32" autocomplete="username"></label>
<label>Password <input name="password" type="password" required maxlength="256" autocomplete="current-password"></label>
<label>Authenticator code <input name="totp" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code"></label>
<button>Log in</button>
</form>`);

const news = (user, rows) => page('News', `
<h1>News</h1>
${user.role === 'editor' ? '<p><a href="/news/new">Write news</a></p>' : ''}
${rows.length ? rows.map((r) => `<article><h2>${esc(r.title)}</h2>
<p class="meta">${esc(r.author || 'unknown')}, ${esc(new Date(r.created_at).toISOString().slice(0, 16).replace('T', ' '))}</p>
<p>${esc(r.body)}</p></article>`).join('\n') : '<p>No news yet.</p>'}`, user);

const newsForm = (user, error) => page('Write news', `
<h1>Write news</h1>
${error ? `<p class="error">${esc(error)}</p>` : ''}
<form method="post" action="/news">
<input type="hidden" name="csrf" value="${esc(user.csrf)}">
<label>Title <input name="title" required maxlength="200"></label>
<label>Text <textarea name="body" required maxlength="5000" rows="8"></textarea></label>
<button>Publish</button>
</form>`, user);

const status = (user, s) => page('Connection', `
<h1>Connection to ORG-DB</h1>
<table>
<tr><th>Database user</th><td>${esc(s.usr)}</td></tr>
<tr><th>TLS</th><td>${esc(s.ssl)}</td></tr>
<tr><th>Protocol</th><td>${esc(s.version)}</td></tr>
<tr><th>Cipher</th><td>${esc(s.cipher)} (${esc(s.bits)} bits)</td></tr>
</table>`, user);

const message = (title, text, user) => page(title, `<h1>${esc(title)}</h1><p>${esc(text)}</p>`, user);

const css = `body{font-family:system-ui,sans-serif;max-width:46rem;margin:0 auto;padding:1rem;color:#222}
header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #ccc;padding-bottom:.5rem}
.right{display:inline}label{display:block;margin:.6rem 0}input,textarea{display:block;width:100%;padding:.4rem;box-sizing:border-box}
button{padding:.4rem 1rem}.error{color:#a00}.meta{color:#666;font-size:.9rem}article{border-bottom:1px solid #eee}
th{text-align:left;padding-right:1rem}`;

module.exports = { esc, login, news, newsForm, status, message, css };
