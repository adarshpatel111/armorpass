// Hash-format detection + optional bcrypt/argon2 verification for migration.

let bcryptModule = null;
let bcryptProvider = null;
let argon2Module = null;

try {
  bcryptModule = require('bcrypt');
  bcryptProvider = 'bcrypt';
} catch {
  try {
    bcryptModule = require('bcryptjs');
    bcryptProvider = 'bcryptjs';
  } catch {
    /* neither installed — bcrypt features will throw a helpful error */
  }
}

try {
  argon2Module = require('argon2');
} catch {
  /* optional */
}

const PATTERNS = {
  armorpass: /^\$armorpass\$v=\d+\$/,
  bcrypt: /^\$2[abyx]?\$\d{2}\$[./A-Za-z0-9]{53}$/,
  argon2: /^\$argon2(i|d|id)\$/,
  pbkdf2_phc: /^\$pbkdf2/i,
  pbkdf2_django: /^pbkdf2_sha\d+\$/,
};

function detectAlgorithm(hash) {
  if (typeof hash !== 'string' || hash.length === 0) return 'unknown';
  for (const [alg, pattern] of Object.entries(PATTERNS)) {
    if (pattern.test(hash)) {
      return alg.startsWith('pbkdf2') ? 'pbkdf2' : alg;
    }
  }
  return 'unknown';
}

async function verifyBcrypt(password, hash) {
  if (!bcryptModule) {
    throw new Error(
      'bcrypt verification requires either "bcrypt" or "bcryptjs". ' +
      'Install one: npm install bcryptjs'
    );
  }
  return bcryptModule.compare(password, hash);
}

async function verifyArgon2(password, hash) {
  if (!argon2Module) {
    throw new Error(
      'argon2 verification requires "argon2". Install: npm install argon2'
    );
  }
  return argon2Module.verify(hash, password);
}

module.exports = {
  detectAlgorithm,
  verifyBcrypt,
  verifyArgon2,
  isBcryptAvailable: () => !!bcryptModule,
  isArgon2Available: () => !!argon2Module,
  getBcryptProvider: () => bcryptProvider,
  PATTERNS,
};