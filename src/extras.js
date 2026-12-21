const crypto = require('crypto');

/**
 * Generate a cryptographically secure random token.
 */
function generateToken(bytes = 32, encoding = 'base64url') {
  return crypto.randomBytes(bytes).toString(encoding);
}

/**
 * Generate a prefixed API key, e.g. "ap_live_<random>".
 */
function generateApiKey({ prefix = 'ap', environment = 'live', bytes = 24 } = {}) {
  return `${prefix}_${environment}_${generateToken(bytes, 'base64url')}`;
}

/**
 * Encrypt plaintext using AES-256-GCM.
 * Returns: base64url(iv).base64url(tag).base64url(ciphertext)
 */
function encrypt(plaintext, key) {
  if (typeof plaintext !== 'string') throw new Error('plaintext must be a string');
  const keyBuf = normalizeKey(key);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [iv, tag, ct].map((b) => b.toString('base64url')).join('.');
}

/**
 * Decrypt a value produced by encrypt().
 */
function decrypt(ciphertext, key) {
  const parts = ciphertext.split('.');
  if (parts.length !== 3) throw new Error('Invalid ciphertext format');
  const [ivB64, tagB64, ctB64] = parts;
  const iv = Buffer.from(ivB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  const ct = Buffer.from(ctB64, 'base64url');
  const keyBuf = normalizeKey(key);
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

function normalizeKey(key) {
  let buf = Buffer.isBuffer(key) ? key : Buffer.from(key, 'base64');
  if (buf.length !== 32) {
    buf = crypto.createHash('sha256').update(buf).digest();
  }
  return buf;
}

module.exports = { generateToken, generateApiKey, encrypt, decrypt };