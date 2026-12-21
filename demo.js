#!/usr/bin/env node
'use strict';

// ─────────────────────────────────────────────────────────────
//  ArmorPass — All-in-one demo
//  Run:  node demo.js
//  Uses: Admin@12345 as the test password
// ─────────────────────────────────────────────────────────────

const PASSWORD = 'Admin@12345';
const PEPPER   = 'demo-pepper-do-not-use-in-prod-32chars!';

// Resolve armorpass from anywhere (npm link, local ./src, or installed)
let armor;
try {
  armor = require('armorpass');
} catch {
  try {
    armor = require('./src');
  } catch {
    console.error('❌ Cannot load armorpass. Run from E:\\armorpass or after `npm link armorpass`.');
    process.exit(1);
  }
}

// ── tiny helpers ─────────────────────────────────────────────
const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  blue: '\x1b[34m', magenta: '\x1b[35m', cyan: '\x1b[36m',
};

const line   = (s = '') => console.log(s);
const hr     = () => line(C.dim + '─'.repeat(64) + C.reset);
const title  = (t) => { line(); line(C.cyan + C.bold + t + C.reset); hr(); };
const ok     = (msg) => line(`  ${C.green}✅${C.reset} ${msg}`);
const fail   = (msg) => line(`  ${C.red}❌${C.reset} ${msg}`);
const info   = (k, v) => line(`  ${C.dim}${k.padEnd(18)}${C.reset} ${v}`);
const step   = (n, total, t) => line(`\n${C.magenta}[${n}/${total}]${C.reset} ${C.bold}${t}${C.reset}`);

const ms = (t0) => Number(process.hrtime.bigint() - t0) / 1e6;
const fmt = (n) => n.toFixed(1) + 'ms';
const shortHash = (h) => h.length > 58 ? h.slice(0, 55) + '…' : h;

let passed = 0, failed = 0;
const assert = (cond, msg) => { if (cond) { ok(msg); passed++; } else { fail(msg); failed++; } };

// ─────────────────────────────────────────────────────────────
//  Main
// ─────────────────────────────────────────────────────────────
(async () => {
  line();
  line(C.bold + C.blue + '╔' + '═'.repeat(62) + '╗' + C.reset);
  line(C.bold + C.blue + '║' + '  🛡️  ArmorPass — Complete Demo'.padEnd(62) + '║' + C.reset);
  line(C.bold + C.blue + '╚' + '═'.repeat(62) + '╝' + C.reset);
  info('Test password', C.yellow + C.bold + PASSWORD + C.reset);
  info('Pepper',        shortHash(PEPPER));
  info('Node',          process.version);
  info('Platform',      process.platform + ' / ' + process.arch);

  // ═════════════════════════════════════════════════════════
  // 1. HASH
  // ═════════════════════════════════════════════════════════
  step(1, 12, 'Hash the password');
  const t1 = process.hrtime.bigint();
  const hash = await armor.hash(PASSWORD);
  const hashMs = ms(t1);
  info('Hash', shortHash(hash));
  info('Time', fmt(hashMs));
  assert(armor.isArmorPassHash(hash), 'Hash has valid ArmorPass format');
  assert(hashMs > 10 && hashMs < 2000, `Hash time reasonable (${fmt(hashMs)})`);

  // ═════════════════════════════════════════════════════════
  // 2. VERIFY — correct password
  // ═════════════════════════════════════════════════════════
  step(2, 12, 'Verify the correct password');
  const t2 = process.hrtime.bigint();
  const valid = await armor.verify(PASSWORD, hash);
  info('Verify time', fmt(ms(t2)));
  assert(valid === true, 'Correct password returns true');

  // ═════════════════════════════════════════════════════════
  // 3. VERIFY — wrong password
  // ═════════════════════════════════════════════════════════
  step(3, 12, 'Reject the wrong password');
  const wrong = await armor.verify('WrongPassword', hash);
  assert(wrong === false, 'Wrong password returns false');

  // ═════════════════════════════════════════════════════════
  // 4. UNIQUE SALTS
  // ═════════════════════════════════════════════════════════
  step(4, 12, 'Unique salt per hash');
  const hashes = await Promise.all([1,2,3,4,5].map(() => armor.hash(PASSWORD)));
  const salts = hashes.map(h => h.split('$')[4]);
  const uniqueSalts = new Set(salts).size;
  info('Unique salts', `${uniqueSalts}/5`);
  assert(uniqueSalts === 5, 'Every hash has a different salt');

  // ═════════════════════════════════════════════════════════
  // 5. PEPPER
  // ═════════════════════════════════════════════════════════
  step(5, 12, 'Pepper — server-side secret');
  const pepperHash = await armor.hash(PASSWORD, { pepper: PEPPER });
  info('Pepper hash', shortHash(pepperHash));
  assert(await armor.verify(PASSWORD, pepperHash, { pepper: PEPPER }) === true,
    'Correct pepper verifies');
  assert(await armor.verify(PASSWORD, pepperHash, { pepper: 'wrong-pepper' }) === false,
    'Wrong pepper fails');
  assert(await armor.verify(PASSWORD, pepperHash) === false,
    'Missing pepper fails');

  // ═════════════════════════════════════════════════════════
  // 6. NEEDS REHASH
  // ═════════════════════════════════════════════════════════
  step(6, 12, 'Auto-rehash detection');
  const weakHash = await armor.hash(PASSWORD, { params: { N: 1024 } });
  info('Weak hash', shortHash(weakHash));
  assert(armor.needsRehash(weakHash) === true, 'Weak params → needsRehash = true');
  assert(armor.needsRehash(hash) === false, 'Current params → needsRehash = false');

  // ═════════════════════════════════════════════════════════
  // 7. PASSWORD STRENGTH
  // ═════════════════════════════════════════════════════════
  step(7, 12, `Password strength of "${PASSWORD}"`);
  const strength = armor.checkStrength(PASSWORD);
  info('Score', `${strength.score}/4  (${['very weak','weak','fair','good','very strong'][strength.score]})`);
  info('Entropy', `~${strength.entropyBits} bits`);
  info('Feedback', strength.feedback.join('; '));
  assert(strength.score >= 2, `Strength score ≥ 2 (got ${strength.score})`);

  // ═════════════════════════════════════════════════════════
  // 8. BREACH CHECK (HIBP)
  // ═════════════════════════════════════════════════════════
  step(8, 12, 'Breach check (Have I Been Pwned)');
  try {
    const breached = await armor.isBreached(PASSWORD);
    info('Breached?', breached ? C.red + 'YES' + C.reset : C.green + 'no' + C.reset);
    ok('HIBP request succeeded (password never sent, only SHA-1 prefix)');
    passed++;
  } catch (err) {
    info('HIBP', C.yellow + 'skipped (network error)' + C.reset);
    info('Reason', err.message);
  }

  // ═════════════════════════════════════════════════════════
  // 9. FORMAT DETECTION
  // ═════════════════════════════════════════════════════════
  step(9, 12, 'Hash format detection');
  info('ArmorPass hash', armor.detectAlgorithm(hash));
  info('bcrypt sample',  armor.detectAlgorithm('$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'));
  info('argon2 sample',  armor.detectAlgorithm('$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA'));
  info('garbage',        armor.detectAlgorithm('not-a-hash'));
  assert(armor.detectAlgorithm(hash) === 'armorpass', 'ArmorPass hash detected correctly');
  assert(armor.detectAlgorithm('$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy') === 'bcrypt',
    'bcrypt hash detected correctly');

  // ═════════════════════════════════════════════════════════
  // 10. BCRYPT MIGRATION (if bcryptjs available)
  // ═════════════════════════════════════════════════════════
  step(10, 12, 'Migrate a legacy bcrypt hash');
  if (armor.isBcryptAvailable()) {
    const bcrypt = require('bcryptjs');
    const bcryptHash = await bcrypt.hash(PASSWORD, 10);
    info('Old bcrypt hash', shortHash(bcryptHash));
    const migrated = await armor.migrate(PASSWORD, bcryptHash);
    info('Migrated?', migrated.migrated ? 'yes' : 'no');
    info('Reason', migrated.reason);
    info('From → To', `${migrated.algorithm} → armorpass`);
    info('New hash', shortHash(migrated.hash));
    assert(migrated.migrated === true, 'bcrypt → armorpass migration succeeded');
    assert(await armor.verify(PASSWORD, migrated.hash) === true, 'Migrated hash verifies');
  } else {
    info('bcryptjs', C.yellow + 'not installed — skipped' + C.reset);
    info('Install', 'npm install --save-dev bcryptjs');
  }

  // ═════════════════════════════════════════════════════════
  // 11. TOKENS & ENCRYPTION
  // ═════════════════════════════════════════════════════════
  step(11, 12, 'Tokens, API keys, AES-256-GCM encryption');
  const token = armor.generateToken(32);
  const apiKey = armor.generateApiKey({ environment: 'live' });
  const key = armor.generateToken(32);
  const ciphertext = armor.encrypt(PASSWORD, key);
  const plaintext = armor.decrypt(ciphertext, key);
  info('Token', shortHash(token));
  info('API key', shortHash(apiKey));
  info('Ciphertext', shortHash(ciphertext));
  assert(token.length > 20, 'Token generated');
  assert(apiKey.startsWith('ap_live_'), 'API key has correct prefix');
  assert(plaintext === PASSWORD, 'Encrypt → decrypt roundtrip succeeds');

  // ═════════════════════════════════════════════════════════
  // 12. LONG PASSWORD (bcrypt 72-byte bug NOT present)
  // ═════════════════════════════════════════════════════════
  step(12, 12, 'Passwords longer than 72 bytes (bcrypt truncates — we do not)');
  const long1 = 'a'.repeat(72) + 'X';
  const long2 = 'a'.repeat(72) + 'Y';
  const [h1, h2] = await Promise.all([armor.hash(long1), armor.hash(long2)]);
  assert(await armor.verify(long1, h2) === false, '72-byte-same-suffix: different passwords rejected');
  assert(await armor.verify(long1, h1) === true,  '73-byte password verifies');
  assert(await armor.verify(long2, h2) === true,  '73-byte password (other suffix) verifies');

  // ═════════════════════════════════════════════════════════
  // SUMMARY
  // ═════════════════════════════════════════════════════════
  title('📊 SUMMARY');
  info('Password used', C.yellow + PASSWORD + C.reset);
  info('Checks passed',  C.green + passed + C.reset);
  info('Checks failed',  failed === 0 ? C.green + failed + C.reset : C.red + failed + C.reset);
  line();

  if (failed === 0) {
    line(C.green + C.bold + '🎉 ALL CHECKS PASSED — ArmorPass is working perfectly!' + C.reset);
    line();
  } else {
    line(C.red + C.bold + `⚠️  ${failed} check(s) failed — investigate above.` + C.reset);
    line();
    process.exit(1);
  }
})().catch((err) => {
  console.error(C.red + '\n💥 Fatal error:' + C.reset, err);
  process.exit(1);
});