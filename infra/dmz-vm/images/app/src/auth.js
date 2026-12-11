// Authentication primitives (Assignment #1, sections 4.2 and 5.2):
//   passwords   Argon2id, 64 MiB, 3 iterations, 4 lanes, random 16-byte salt (argon2)
//   2nd factor  TOTP (RFC 6238), 6 digits, 30 s step, 160-bit secret (otplib)
//   at rest     TOTP secret encrypted with AES-256-GCM (Node crypto), key = Docker secret
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const argon2 = require('argon2');
const { authenticator } = require('otplib');

const ARGON2 = { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 4, hashLength: 32 };
const STEP = 30;

function loadKey(file) {
  const hex = fs.readFileSync(file, 'utf8').trim();
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error(`${file}: expected 256-bit key in hex`);
  return Buffer.from(hex, 'hex');
}

function makeAuth({ totpKeyFile, issuer, window }) {
  const key = loadKey(totpKeyFile);
  authenticator.options = { step: STEP, digits: 6, window };

  // A real Argon2id hash of a random password: verifying against it when the
  // user does not exist costs the same time, so the response time does not
  // reveal whether a username exists.
  const dummy = argon2.hash(crypto.randomBytes(32).toString('hex'), ARGON2);

  return {
    hashPassword: (pw) => argon2.hash(pw, ARGON2),

    async verifyPassword(hash, pw) {
      try {
        return await argon2.verify(hash || (await dummy), pw);
      } catch {
        return false;
      }
    },

    newTotpSecret: () => authenticator.generateSecret(20),            // 20 bytes = 160 bits, base32
    totpUri: (username, secret) => authenticator.keyuri(username, issuer, secret),

    // Returns the time step of a valid code, or null. The caller stores the
    // step and rejects any code whose step is not newer (no reuse).
    totpStep(secret, code) {
      if (!secret || !/^[0-9]{6}$/.test(code)) return null;
      const delta = authenticator.checkDelta(code, secret);
      return delta === null ? null : Math.floor(Date.now() / 1000 / STEP) + delta;
    },

    // AES-256-GCM, 96-bit random nonce, 128-bit tag. The username is the
    // additional authenticated data: a ciphertext copied to another user's row
    // does not decrypt.
    encryptSecret(username, secret) {
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', key, iv);
      c.setAAD(Buffer.from(`totp:${username}`));
      const ct = Buffer.concat([c.update(secret, 'utf8'), c.final()]);
      return `v1:${Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64')}`;
    },

    decryptSecret(username, enc) {
      try {
        const [v, b64] = String(enc).split(':');
        if (v !== 'v1') return null;
        const raw = Buffer.from(b64, 'base64');
        const d = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
        d.setAAD(Buffer.from(`totp:${username}`));
        d.setAuthTag(raw.subarray(12, 28));
        return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8');
      } catch {
        return null;                                                   // tampered or wrong key
      }
    },
  };
}

module.exports = { makeAuth };
