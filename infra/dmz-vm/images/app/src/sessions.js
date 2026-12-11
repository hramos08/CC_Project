// Server-side sessions, in memory (one app process). The cookie holds only a
// random 256-bit id:
//   __Host-sid; Secure; HttpOnly; SameSite=Strict; Path=/
// __Host- forces Secure, Path=/ and no Domain (the browser refuses it otherwise),
// HttpOnly hides it from JavaScript, SameSite=Strict keeps it out of cross-site
// requests (first CSRF defence; the second is the per-session token in every form).
// The id changes at login (no session fixation); idle and absolute timeouts.
'use strict';
const crypto = require('node:crypto');

const COOKIE = '__Host-sid';

function makeSessions({ idleMinutes, maxHours }) {
  const store = new Map();
  const idle = idleMinutes * 60e3;
  const max = maxHours * 3600e3;

  const newId = () => crypto.randomBytes(32).toString('base64url');
  const cookie = (id, age) =>
    `${COOKIE}=${id}; Path=/; Secure; HttpOnly; SameSite=Strict${age === 0 ? '; Max-Age=0' : ''}`;

  function create(res, data) {
    const id = newId();
    const now = Date.now();
    const s = { ...data, csrf: crypto.randomBytes(32).toString('base64url'), created: now, seen: now };
    store.set(id, s);
    res.setHeader('Set-Cookie', cookie(id));
    return s;
  }

  function get(req) {
    const m = /(?:^|;\s*)__Host-sid=([A-Za-z0-9_-]{43})(?:;|$)/.exec(req.headers.cookie || '');
    if (!m) return null;
    const s = store.get(m[1]);
    const now = Date.now();
    if (!s || now - s.seen > idle || now - s.created > max) {
      store.delete(m[1]);
      return null;
    }
    s.seen = now;
    s.id = m[1];
    return s;
  }

  function destroy(req, res) {
    const s = get(req);
    if (s) store.delete(s.id);
    res.setHeader('Set-Cookie', cookie('', 0));
  }

  // Constant-time comparison of the CSRF token of a form.
  function checkCsrf(s, token) {
    if (!s || typeof token !== 'string') return false;
    const a = Buffer.from(s.csrf);
    const b = Buffer.from(token);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  setInterval(() => {
    const now = Date.now();
    for (const [id, s] of store) if (now - s.seen > idle || now - s.created > max) store.delete(id);
  }, 60e3).unref();

  return { create, get, destroy, checkCsrf };
}

module.exports = { makeSessions };
