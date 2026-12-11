// Connection to ORG-DB (Internal VM, 10.30.0.10:5432) over TLS 1.3.
//
// Two pools, one per role (least privilege, Assignment #1 section 4.4):
//   ro  app_ro  reads the news (SELECT only)
//   rw  app_rw  login, users, new news (SELECT/INSERT/UPDATE)
//
// TLS = libpq's sslmode=verify-full: the server certificate must chain to the
// CC chain in ca.pem (pinned and checked by scripts/tls.sh when it was
// installed), be valid for db.cc.local, and not be revoked in the CRLs of the
// CC Root CA and the CC Issuing CA (PostgreSQL has no OCSP). Without these
// files the app does not connect at all: there is no fallback to an
// unverified or unencrypted connection.
'use strict';
const fs = require('node:fs');
const { Pool } = require('pg');

// Node reads one CRL per string: crls.pem (root + issuing) becomes an array.
const splitCrls = (pem) => pem.match(/-----BEGIN X509 CRL-----[\s\S]+?-----END X509 CRL-----/g) || [];

function tlsOptions(cfg) {
  const crl = splitCrls(fs.readFileSync(cfg.crl, 'utf8'));
  if (crl.length === 0) throw Object.assign(new Error(`${cfg.crl}: no CRL`), { code: 'NO_CRL' });
  return {
    ca: fs.readFileSync(cfg.ca, 'utf8'),
    crl,                                           // with crl set, Node checks the CRL of every certificate of the chain
    servername: cfg.host,                          // SNI + name check (checkServerIdentity)
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
  };
}

function makeDb(cfg, secretsDir) {
  const pw = (r) => fs.readFileSync(`${secretsDir}/db_${r}_password`, 'utf8').trim();
  let pools = null;
  let lastError = null;

  function open() {
    let ssl;
    try {
      ssl = tlsOptions(cfg);
    } catch (e) {
      lastError = `TLS files missing (${e.code || e.message}): run scripts/tls.sh on the DMZ VM`;
      console.error(`db: ${lastError}`);
      return null;
    }
    const base = {
      host: cfg.host, port: cfg.port, database: cfg.database, ssl,
      max: 5, idleTimeoutMillis: 30000, connectionTimeoutMillis: cfg.connectTimeoutMs,
      application_name: 'cc-app',
    };
    const p = {
      ro: new Pool({ ...base, user: 'app_ro', password: pw('app_ro') }),
      rw: new Pool({ ...base, user: 'app_rw', password: pw('app_rw') }),
    };
    for (const [name, pool] of Object.entries(p)) {
      pool.on('error', (e) => console.error(`db(${name}): ${e.message}`));
    }
    return p;
  }

  async function query(which, text, params) {
    if (!pools) pools = open();
    if (!pools) throw new Error(lastError);
    try {
      return await pools[which].query(text, params);
    } catch (e) {
      // Do not show TLS / connection details to the user; they go to the log.
      console.error(`db(${which}): ${e.code || ''} ${e.message}`);
      throw e;
    }
  }

  // SIGHUP (scripts/tls.sh after a new CRL or CA chain): new pools with the new files.
  async function reload() {
    const old = pools;
    pools = open();
    if (old) await Promise.allSettled([old.ro.end(), old.rw.end()]);
    console.log('db: TLS files reloaded');
  }

  return { ro: (t, p) => query('ro', t, p), rw: (t, p) => query('rw', t, p), reload };
}

module.exports = { makeDb };
