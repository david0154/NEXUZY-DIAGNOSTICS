const crypto = require('crypto');
const config = require('./config');

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function uuid() {
  return crypto.randomUUID();
}

function now() {
  return new Date().toISOString();
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

// Password hashing with scrypt (a memory-hard KDF available in Node core).
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, KEY_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  try {
    const parts = String(stored).split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const [, N, r, p, saltHex, hashHex] = parts;
    const expected = Buffer.from(hashHex, 'hex');
    const actual = crypto.scryptSync(String(password), Buffer.from(saltHex, 'hex'), expected.length, {
      N: Number(N), r: Number(r), p: Number(p)
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch (err) {
    return false;
  }
}

function deriveKey() {
  return crypto.createHash('sha256').update(config.appKey).digest();
}

function encrypt(plain) {
  if (plain === null || plain === undefined) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(), iv);
  const enc = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}.${tag.toString('hex')}.${enc.toString('hex')}`;
}

function decrypt(value) {
  try {
    const [ivHex, tagHex, dataHex] = String(value).split('.');
    const decipher = crypto.createDecipheriv('aes-256-gcm', deriveKey(), Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]).toString('utf8');
  } catch (err) {
    return null;
  }
}

// ---- TOTP (RFC 6238, SHA-1, 30s step, 6 digits) ----
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function totpCode(secret, counter) {
  const key = base32Decode(secret);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(code % 1000000).padStart(6, '0');
}

function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function verifyTotp(secret, token, window = 1) {
  const clean = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  const counter = Math.floor(Date.now() / 1000 / 30);
  for (let delta = -window; delta <= window; delta += 1) {
    if (safeEqual(totpCode(secret, counter + delta), clean)) return true;
  }
  return false;
}

function totpUri(issuer, account, secret) {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

function generateRecoveryCodes(count = 10) {
  const codes = [];
  for (let i = 0; i < count; i += 1) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return codes;
}

function hashRecoveryCode(code) {
  const normalized = String(code).trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  return sha256Hex(`recovery:${normalized}:${config.appKey}`);
}

function consumeRecoveryCode(storedJson, code) {
  const hashes = JSON.parse(storedJson || '[]');
  const target = hashRecoveryCode(code);
  const idx = hashes.findIndex(item => safeEqual(item, target));
  if (idx === -1) return { ok: false, remaining: hashes };
  hashes.splice(idx, 1);
  return { ok: true, remaining: hashes };
}

// ---- Request signing for installations ----
function signRequest(secret, method, path, timestamp, nonce, bodyText) {
  const bodyHash = sha256Hex(bodyText || '');
  const payload = `${String(method).toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

function verifySignature(secret, method, path, timestamp, nonce, bodyText, signature) {
  const expected = signRequest(secret, method, path, timestamp, nonce, bodyText);
  return safeEqual(expected, String(signature || '').toLowerCase());
}

module.exports = {
  randomToken, uuid, now, sha256Hex, safeEqual,
  hashPassword, verifyPassword, encrypt, decrypt,
  generateTotpSecret, totpCode, verifyTotp, totpUri, generateRecoveryCodes, hashRecoveryCode, consumeRecoveryCode,
  signRequest, verifySignature
};
