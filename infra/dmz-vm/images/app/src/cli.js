// User administration of the web application. Run inside the app container:
//
//   docker compose exec app node cli.js add-user <username> <editor|reader>
//       asks for the password (twice) on stdin, stores the Argon2id hash and a new
//       TOTP secret (encrypted), prints the otpauth:// URI to load in an
//       authenticator app (Google Authenticator, Aegis, FreeOTP...).
//   docker compose exec app node cli.js list-users
//
// It uses the same Docker secrets and the same TLS connection as the app.
'use strict';
const fs = require('node:fs');
const readline = require('node:readline');
const { makeAuth } = require('./auth');
const { makeDb } = require('./db');

const config = JSON.parse(fs.readFileSync(process.env.APP_CONFIG || '/etc/app/config.json', 'utf8'));
const SECRETS = process.env.SECRETS_DIR || '/run/secrets';
const auth = makeAuth({ totpKeyFile: `${SECRETS}/app_totp_enc_key`, ...config.totp });
const db = makeDb(config.db, SECRETS);

// Reads the next n lines of stdin (works with a terminal and with a pipe: the
// lines of a pipe can all arrive before a second question would be asked).
async function readLines(n, prompt) {
  process.stderr.write(prompt);
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  const lines = [];
  for await (const line of rl) {
    lines.push(line);
    if (lines.length === n) break;
    process.stderr.write('again: ');
  }
  rl.close();
  return lines;
}

async function addUser(username, role) {
  if (!/^[a-z0-9._-]{3,32}$/.test(username || '')) throw new Error('username: 3-32 of a-z 0-9 . _ -');
  if (!['editor', 'reader'].includes(role)) throw new Error('role: editor or reader');
  const [pw = '', pw2] = await readLines(2, 'password (min. 12 characters): ');
  process.stderr.write('\n');
  if (pw !== pw2) throw new Error('the passwords differ');
  if (pw.length < 12 || pw.length > 256) throw new Error('the password must have 12 to 256 characters');

  const secret = auth.newTotpSecret();
  const hash = await auth.hashPassword(pw);
  await db.rw('INSERT INTO users (username, password_hash, totp_secret_enc, role) VALUES ($1, $2, $3, $4)',
    [username, hash, auth.encryptSecret(username, secret), role]);
  console.log(`user ${username} (${role}) created`);
  console.log(`TOTP secret: ${secret}`);
  console.log(`otpauth URI: ${auth.totpUri(username, secret)}`);
  console.log('Load it in an authenticator app now; it is not shown again (only its encrypted form is stored).');
}

async function listUsers() {
  const r = await db.ro('SELECT id, username, role FROM users ORDER BY id');
  for (const u of r.rows) console.log(`${u.id}\t${u.username}\t${u.role}`);
}

(async () => {
  const [cmd, ...args] = process.argv.slice(2);
  try {
    if (cmd === 'add-user') await addUser(...args);
    else if (cmd === 'list-users') await listUsers();
    else throw new Error('usage: node cli.js add-user <username> <editor|reader> | list-users');
    process.exit(0);
  } catch (e) {
    console.error(`error: ${e.message}`);
    process.exit(1);
  }
})();
