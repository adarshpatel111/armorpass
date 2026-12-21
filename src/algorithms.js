const crypto = require('crypto');
const { promisify } = require('util');

const scryptAsync = promisify(crypto.scrypt);
const pbkdf2Async = promisify(crypto.pbkdf2);

// Which params are persisted inside the hash string
const PERSISTED_PARAMS = {
  scrypt: ['N', 'r', 'p', 'keylen'],
  pbkdf2: ['iterations', 'digest', 'keylen'],
  argon2: ['memoryCost', 'timeCost', 'parallelism', 'keylen'],
};

const ALGORITHMS = {
  scrypt: {
    defaultParams: { N: 32768, r: 8, p: 1, keylen: 64 },
    async derive(password, salt, params) {
      return scryptAsync(password, salt, params.keylen, {
        N: params.N,
        r: params.r,
        p: params.p,
        maxmem: 128 * params.N * params.r * 2,
      });
    },
    deriveSync(password, salt, params) {
      return crypto.scryptSync(password, salt, params.keylen, {
        N: params.N,
        r: params.r,
        p: params.p,
        maxmem: 128 * params.N * params.r * 2,
      });
    },
  },

  pbkdf2: {
    defaultParams: { iterations: 600000, digest: 'sha512', keylen: 64 },
    async derive(password, salt, params) {
      return pbkdf2Async(password, salt, params.iterations, params.keylen, params.digest);
    },
    deriveSync(password, salt, params) {
      return crypto.pbkdf2Sync(password, salt, params.iterations, params.keylen, params.digest);
    },
  },
};

// Optional Argon2 support (only if the user installs `argon2`)
let argon2Module = null;
try {
  argon2Module = require('argon2');
} catch {
  /* not installed — fine */
}

if (argon2Module) {
  ALGORITHMS.argon2 = {
    defaultParams: { memoryCost: 65536, timeCost: 3, parallelism: 4, keylen: 32 },
    async derive(password, salt, params) {
      return argon2Module.hash(password, {
        type: argon2Module.argon2id,
        salt,
        memoryCost: params.memoryCost,
        timeCost: params.timeCost,
        parallelism: params.parallelism,
        hashLength: params.keylen,
        raw: true,
      });
    },
    deriveSync(password, salt, params) {
      return argon2Module.hashSync(password, {
        type: argon2Module.argon2id,
        salt,
        memoryCost: params.memoryCost,
        timeCost: params.timeCost,
        parallelism: params.parallelism,
        hashLength: params.keylen,
        raw: true,
      });
    },
  };
}

function getAlgorithm(name) {
  const alg = ALGORITHMS[name];
  if (!alg) {
    const available = Object.keys(ALGORITHMS).join(', ');
    throw new Error(`Unknown algorithm "${name}". Available: ${available}`);
  }
  return alg;
}

function persistedParams(algName, params) {
  const keys = PERSISTED_PARAMS[algName] || [];
  const out = {};
  for (const k of keys) out[k] = params[k];
  return out;
}

function DEFAULT_ALGORITHM() {
  return argon2Module ? 'argon2' : 'scrypt';
}

module.exports = {
  ALGORITHMS,
  getAlgorithm,
  persistedParams,
  DEFAULT_ALGORITHM,
};