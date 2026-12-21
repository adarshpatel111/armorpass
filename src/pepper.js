const crypto = require('crypto');

/**
 * Mix a server-side secret (pepper) into the password before hashing.
 * Uses HMAC-SHA256 so the output is a fixed-length, uniform string.
 */
function applyPepper(password, pepper) {
  if (!pepper) return password;
  if (typeof pepper !== 'string' && !Buffer.isBuffer(pepper)) {
    throw new Error('Pepper must be a string or Buffer');
  }
  return crypto.createHmac('sha256', pepper).update(password).digest('hex');
}

module.exports = { applyPepper };