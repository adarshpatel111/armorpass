const FORMAT_VERSION = 1;
const PREFIX = 'armorpass';

/**
 * Encode a hash into a self-contained PHC-like string.
 * Format: $armorpass$v=1$alg=scrypt,N=32768,r=8,p=1,keylen=64$<salt_b64url>$<hash_b64url>
 */
function encode({ alg, params, salt, hash }) {
  const entries = [['alg', alg], ...Object.entries(params)];
  const paramStr = entries.map(([k, v]) => `${k}=${v}`).join(',');
  return `$${PREFIX}$v=${FORMAT_VERSION}$${paramStr}$${salt}$${hash}`;
}

/**
 * Decode a hash string. Throws on malformed input.
 */
function decode(str) {
  if (typeof str !== 'string') throw new Error('Hash must be a string');
  const parts = str.split('$');
  if (parts.length !== 6 || parts[0] !== '' || parts[1] !== PREFIX) {
    throw new Error('Invalid ArmorPass hash format');
  }
  const version = parseInt(parts[2].replace('v=', ''), 10);
  if (version !== FORMAT_VERSION) {
    throw new Error(`Unsupported ArmorPass format version: ${version}`);
  }

  const paramStr = parts[3];
  let alg;
  const params = {};
  for (const pair of paramStr.split(',')) {
    const eq = pair.indexOf('=');
    const k = pair.slice(0, eq);
    const raw = pair.slice(eq + 1);
    const num = Number(raw);
    const v = Number.isNaN(num) ? raw : num;
    if (k === 'alg') alg = v;
    else params[k] = v;
  }
  if (!alg) throw new Error('Missing algorithm in hash');

  return { version, alg, params, salt: parts[4], hash: parts[5] };
}

function isArmorPassHash(str) {
  return typeof str === 'string' && str.startsWith(`$${PREFIX}$`);
}

module.exports = { encode, decode, isArmorPassHash, FORMAT_VERSION };