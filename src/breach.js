const crypto = require('crypto');
const https = require('https');

/**
 * Check if a password has appeared in known data breaches.
 * Uses the HIBP k-anonymity API — the full password NEVER leaves your server.
 */
function isBreached(password, { timeout = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    if (typeof password !== 'string' || password.length === 0) {
      return resolve(false);
    }

    const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);

    const req = https.get(
      {
        hostname: 'api.pwnedpasswords.com',
        path: `/range/${prefix}`,
        headers: { 'User-Agent': 'ArmorPass/1.0' },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          const found = data
            .split('\n')
            .some((line) => {
              const [hashSuffix, count] = line.trim().split(':');
              return hashSuffix === suffix && parseInt(count, 10) > 0;
            });
          resolve(found);
        });
      }
    );

    req.setTimeout(timeout, () => {
      req.destroy();
      reject(new Error('HIBP request timed out'));
    });
    req.on('error', reject);
  });
}

module.exports = { isBreached };