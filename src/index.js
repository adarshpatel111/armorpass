const crypto = require('crypto');
const { encode, decode, isArmorPassHash } = require('./format');
const {
  getAlgorithm,
  persistedParams,
  DEFAULT_ALGORITHM,
  ALGORITHMS,
} = require('./algorithms');
const { applyPepper } = require('./pepper');
const { checkStrength } = require('./strength');
const { isBreached } = require('./breach');
const extras = require('./extras');
const migration = require('./migration');

const DEFAULT_SALT_LENGTH = 16;

function validatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must be a non-empty string');
  }
}

// ─────────────────────────────────────────
// Core: hash / verify
// ─────────────────────────────────────────

async function hash(password, options = {}) {
  validatePassword(password);
  const algName = options.algorithm || DEFAULT_ALGORITHM();
  const algorithm = getAlgorithm(algName);
  const params = { ...algorithm.defaultParams, ...(options.params || {}) };

  const salt = crypto.randomBytes(options.saltLength || DEFAULT_SALT_LENGTH);
  const effectivePassword = applyPepper(password, options.pepper);
  const derivedKey = await algorithm.derive(effectivePassword, salt, params);

  return encode({
    alg: algName,
    params: persistedParams(algName, params),
    salt: salt.toString('base64url'),
    hash: derivedKey.toString('base64url'),
  });
}

function hashSync(password, options = {}) {
  validatePassword(password);
  const algName = options.algorithm || DEFAULT_ALGORITHM();
  const algorithm = getAlgorithm(algName);
  const params = { ...algorithm.defaultParams, ...(options.params || {}) };

  const salt = crypto.randomBytes(options.saltLength || DEFAULT_SALT_LENGTH);
  const effectivePassword = applyPepper(password, options.pepper);
  const derivedKey = algorithm.deriveSync(effectivePassword, salt, params);

  return encode({
    alg: algName,
    params: persistedParams(algName, params),
    salt: salt.toString('base64url'),
    hash: derivedKey.toString('base64url'),
  });
}

async function verify(password, storedHash, options = {}) {
  try {
    if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
    const decoded = decode(storedHash);
    const algorithm = getAlgorithm(decoded.alg);

    const effectivePassword = applyPepper(password, options.pepper);
    const salt = Buffer.from(decoded.salt, 'base64url');
    const expected = Buffer.from(decoded.hash, 'base64url');

    const derived = await algorithm.derive(effectivePassword, salt, decoded.params);

    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function verifySync(password, storedHash, options = {}) {
  try {
    if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
    const decoded = decode(storedHash);
    const algorithm = getAlgorithm(decoded.alg);

    const effectivePassword = applyPepper(password, options.pepper);
    const salt = Buffer.from(decoded.salt, 'base64url');
    const expected = Buffer.from(decoded.hash, 'base64url');

    const derived = algorithm.deriveSync(effectivePassword, salt, decoded.params);

    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function needsRehash(storedHash, options = {}) {
  try {
    if (!isArmorPassHash(storedHash)) return true;
    const decoded = decode(storedHash);
    const targetAlg = options.algorithm || DEFAULT_ALGORITHM();

    if (decoded.alg !== targetAlg) return true;

    const algorithm = getAlgorithm(targetAlg);
    const target = { ...algorithm.defaultParams, ...(options.params || {}) };

    if (decoded.alg === 'scrypt') {
      return (
        (decoded.params.N || 0) < target.N ||
        (decoded.params.r || 0) < target.r ||
        (decoded.params.p || 0) < target.p ||
        (decoded.params.keylen || 0) < target.keylen
      );
    }
    if (decoded.alg === 'pbkdf2') {
      return (
        (decoded.params.iterations || 0) < target.iterations ||
        (decoded.params.keylen || 0) < target.keylen
      );
    }
    if (decoded.alg === 'argon2') {
      return (
        (decoded.params.memoryCost || 0) < target.memoryCost ||
        (decoded.params.timeCost || 0) < target.timeCost ||
        (decoded.params.parallelism || 0) < target.parallelism
      );
    }
    return false;
  } catch {
    return true;
  }
}

// ─────────────────────────────────────────
// Migration & format detection
// ─────────────────────────────────────────

function detectAlgorithm(hash) {
  return migration.detectAlgorithm(hash);
}

async function verifyAuto(password, hash, options = {}) {
  const alg = migration.detectAlgorithm(hash);
  switch (alg) {
    case 'armorpass':
      return verify(password, hash, options);
    case 'bcrypt':
      return migration.verifyBcrypt(password, hash);
    case 'argon2':
      return migration.verifyArgon2(password, hash);
    default:
      throw new Error(`Unsupported or unknown hash format: ${alg}`);
  }
}

async function migrate(password, oldHash, options = {}) {
  const alg = migration.detectAlgorithm(oldHash);

  if (alg === 'armorpass' && !needsRehash(oldHash, options)) {
    return {
      migrated: false,
      hash: oldHash,
      algorithm: alg,
      reason: 'already-current',
    };
  }

  let valid;
  try {
    valid = await verifyAuto(password, oldHash, options);
  } catch (err) {
    return {
      migrated: false,
      hash: oldHash,
      algorithm: alg,
      reason: 'verify-error',
      error: err.message,
    };
  }

  if (!valid) {
    return {
      migrated: false,
      hash: oldHash,
      algorithm: alg,
      reason: 'password-mismatch',
    };
  }

  const newHash = await hash(password, options);
  return {
    migrated: true,
    hash: newHash,
    algorithm: alg,
    reason: 'rehashed',
  };
}

// ─────────────────────────────────────────
// Public API
// ─────────────────────────────────────────

module.exports = {
  // Core
  hash,
  hashSync,
  verify,
  verifySync,
  needsRehash,

  // Analysis
  checkStrength,
  isBreached,

  // Extras
  generateToken: extras.generateToken,
  generateApiKey: extras.generateApiKey,
  encrypt: extras.encrypt,
  decrypt: extras.decrypt,

  // Introspection
  isArmorPassHash,
  DEFAULT_ALGORITHM,
  ALGORITHMS,

  // Migration & format detection
  detectAlgorithm,
  verifyAuto,
  migrate,
  isBcryptAvailable: migration.isBcryptAvailable,
  isArgon2Available: migration.isArgon2Available,
};