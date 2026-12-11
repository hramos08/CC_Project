// CC Lab web application (DMZ VM, behind nginx). Listens only on 127.0.0.1:3000:
// nginx terminates TLS 1.3, runs the WAF and forwards plain HTTP on loopback.
//
//   GET  /login, POST /login   password (Argon2id) + TOTP code, both required
//   GET  /                     news (app_ro)
//   GET  /news/new, POST /news write news (role editor, app_rw)
//   GET  /status               TLS of this app's connection to ORG-DB (evidence)
//   POST /logout
//   GET  /health               liveness for the Docker HEALTHCHECK (no database)
//
// Users are created with cli.js (docker compose exec app node cli.js add-user ...).
'use strict';
const fs = require('node:fs');
const express = require('express');
const { makeAuth } = require('./auth');
const { makeDb } = require('./db');
const { makeSessions } = require('./sessions');
const views = require('./views');

const config = JSON.parse(fs.readFileSync(process.env.APP_CONFIG || '/etc/app/config.json', 'utf8'));
const SECRETS = process.env.SECRETS_DIR || '/run/secrets';

const auth = makeAuth({ totpKeyFile: `${SECRETS}/app_totp_enc_key`, ...config.totp });
const db = makeDb(config.db, SECRETS);
const sessions = makeSessions(config.session);

const app = express();
app.disable('x-powered-by');
// nginx (127.0.0.1) sets X-Forwarded-For to the client address; only loopback is trusted.
app.set('trust proxy', 'loopback');
app.use(express.urlencoded({ extended: false, limit: '16kb', parameterLimit: 10 }));

// Usernames are written to the log, which Fail2ban reads: keep them to a safe
// alphabet, so a crafted name cannot forge a log line.
const safeName = (u) => (/^[a-z0-9._-]{1,32}$/.test(u) ? u : '<invalid>');
const str = (v, max) => (typeof v === 'string' && v.length <= max ? v : '');

app.get('/health', (req, res) => res.type('text').send('ok\n'));
app.get('/static/style.css', (req, res) => res.type('css').set('Cache-Control', 'max-age=3600').send(views.css));

// Every other route needs a session; requireUser also loads it.
function requireUser(role) {
  return (req, res, next) => {
    const s = sessions.get(req);
    if (!s || !s.uid) return res.redirect(303, '/login');
    if (role && s.role !== role) return res.status(403).send(views.message('Forbidden', 'Your role cannot do this.', s));
    req.user = s;
    next();
  };
}
function requireCsrf(req, res, next) {
  if (!sessions.checkCsrf(req.user, req.body.csrf)) {
    console.log(`CSRF FAIL ip=${req.ip} path=${req.path}`);
    return res.status(403).send(views.message('Forbidden', 'Invalid form token. Reload the page.'));
  }
  next();
}

// --- Login -------------------------------------------------------------------
// The login form gets an anonymous session, so that it also carries a CSRF token.
app.get('/login', (req, res) => {
  const s = sessions.get(req);
  if (s && s.uid) return res.redirect(303, '/');
  res.send(views.login((s || sessions.create(res, { uid: null })).csrf));
});

app.post('/login', async (req, res) => {
  const pre = sessions.get(req);
  const username = str(req.body.username, 32).toLowerCase();
  const password = str(req.body.password, 256);
  const code = str(req.body.totp, 6);
  const fail = (status, why) => {
    // One message for every failure: it does not say which factor was wrong.
    // The log line (with the real client IP) is what Fail2ban reads.
    console.log(`LOGIN FAIL ip=${req.ip} user=${safeName(username)} reason=${why}`);
    const s = pre || sessions.create(res, { uid: null });
    res.status(status).send(views.login(s.csrf, 'Invalid username, password or code.'));
  };

  if (!sessions.checkCsrf(pre, req.body.csrf)) return fail(403, 'csrf');

  let user;
  try {
    const r = await db.rw(
      'SELECT id, username, password_hash, totp_secret_enc, totp_last_step, role FROM users WHERE username = $1',
      [username]);
    user = r.rows[0];
  } catch {
    return res.status(503).send(views.message('Unavailable', 'The service is temporarily unavailable.'));
  }

  // Both factors are always checked (same work whether or not the user exists).
  const pwOk = await auth.verifyPassword(user?.password_hash, password);
  const step = auth.totpStep(user ? auth.decryptSecret(user.username, user.totp_secret_enc) : null, code);
  if (!user || !pwOk || step === null) {
    return fail(401, !user ? 'user' : !pwOk ? 'password' : 'totp');
  }
  // Single use: the UPDATE succeeds only if this step is newer than the last one
  // accepted (atomic, so two parallel requests with the same code cannot both pass).
  const upd = await db.rw('UPDATE users SET totp_last_step = $1 WHERE id = $2 AND totp_last_step < $1', [step, user.id]);
  if (upd.rowCount !== 1) return fail(401, 'totp-reused');

  if (pre) sessions.destroy(req, res);
  sessions.create(res, { uid: Number(user.id), username: user.username, role: user.role });
  console.log(`LOGIN OK ip=${req.ip} user=${user.username}`);
  res.redirect(303, '/');
});

app.post('/logout', requireUser(), requireCsrf, (req, res) => {
  sessions.destroy(req, res);
  res.redirect(303, '/login');
});

// --- News ----------------------------------------------------------------------
app.get('/', requireUser(), async (req, res) => {
  try {
    const r = await db.ro(`SELECT n.title, n.body, n.created_at, u.username AS author
                           FROM news n LEFT JOIN users u ON u.id = n.author_id
                           ORDER BY n.created_at DESC LIMIT 50`);
    res.send(views.news(req.user, r.rows));
  } catch {
    res.status(503).send(views.message('Unavailable', 'The service is temporarily unavailable.', req.user));
  }
});

app.get('/news/new', requireUser('editor'), (req, res) => res.send(views.newsForm(req.user)));

app.post('/news', requireUser('editor'), requireCsrf, async (req, res) => {
  const title = str(req.body.title, 200).trim();
  const body = str(req.body.body, 5000).trim();
  if (!title || !body) return res.status(400).send(views.newsForm(req.user, 'Title and text are required.'));
  try {
    // Parameterised query: the text never becomes SQL.
    await db.rw('INSERT INTO news (title, body, author_id) VALUES ($1, $2, $3)', [title, body, req.user.uid]);
    console.log(`NEWS ip=${req.ip} user=${req.user.username}`);
    res.redirect(303, '/');
  } catch {
    res.status(503).send(views.message('Unavailable', 'The service is temporarily unavailable.', req.user));
  }
});

app.get('/status', requireUser(), async (req, res) => {
  try {
    const r = await db.ro(`SELECT current_user AS usr, ssl, version, cipher, bits
                           FROM pg_stat_ssl WHERE pid = pg_backend_pid()`);
    res.send(views.status(req.user, r.rows[0]));
  } catch {
    res.status(503).send(views.message('Unavailable', 'The service is temporarily unavailable.', req.user));
  }
});

app.use((req, res) => res.status(404).send(views.message('Not found', 'This page does not exist.')));
app.use((err, req, res, next) => {                                    // eslint-disable-line no-unused-vars
  console.error(`error: ${err.message}`);
  res.status(err.status === 413 ? 413 : 400).send(views.message('Bad request', 'The request could not be processed.'));
});

// Express 5 passes a listen error (e.g. EADDRINUSE) to the callback.
const server = app.listen(config.port, config.listen, (err) => {
  if (err) {
    console.error(`cannot listen on ${config.listen}:${config.port}: ${err.code || err.message}`);
    process.exit(1);
  }
  console.log(`app listening on ${config.listen}:${config.port}`);
});

process.on('SIGHUP', () => db.reload().catch((e) => console.error(`db reload: ${e.message}`)));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
