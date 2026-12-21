const test = require('node:test');
const assert = require('node:assert/strict');
const armor = require('../src');

// ─────────────────────────────────────────
// Core hashing
// ─────────────────────────────────────────

test('hash + verify roundtrip', async () => {
  const pw = 'CorrectHorseBatteryStaple!';
  const h = await armor.hash(pw);
  assert.ok(armor.isArmorPassHash(h));
  assert.equal(await armor.verify(pw, h), true);
  assert.equal(await armor.verify('wrong', h), false);
});

test('hashSync + verifySync', () => {
  const h = armor.hashSync('secret');
  assert.equal(armor.verifySync('secret', h), true);
  assert.equal(armor.verifySync('nope', h), false);
});

test('pepper must match', async () => {
  const h = await armor.hash('pw', { pepper: 'my-pepper' });
  assert.equal(await armor.verify('pw', h, { pepper: 'my-pepper' }), true);
  assert.equal(await armor.verify('pw', h, { pepper: 'wrong' }), false);
  assert.equal(await armor.verify('pw', h), false);
});

test('needsRehash detects outdated params', async () => {
  const weak = await armor.hash('pw', { params: { N: 1024 } });
  assert.equal(armor.needsRehash(weak), true);

  const fresh = await armor.hash('pw');
  assert.equal(armor.needsRehash(fresh), false);
});

// ─────────────────────────────────────────
// Analysis
// ─────────────────────────────────────────

test('checkStrength scores correctly', () => {
  assert.equal(armor.checkStrength('password').score, 0);
  assert.ok(armor.checkStrength('aB3!xY9@zQ2#mN7').score >= 3);
});

// ─────────────────────────────────────────
// Extras
// ─────────────────────────────────────────

test('generateToken / generateApiKey', () => {
  const t = armor.generateToken(16);
  assert.ok(t.length > 0);
  const k = armor.generateApiKey({ environment: 'test' });
  assert.ok(k.startsWith('ap_test_'));
});

test('encrypt + decrypt roundtrip', () => {
  const key = armor.generateToken(32);
  const ct = armor.encrypt('hello world', key);
  assert.equal(armor.decrypt(ct, key), 'hello world');
});

test('malformed hash fails gracefully', async () => {
  assert.equal(await armor.verify('pw', 'not-a-hash'), false);
  assert.equal(await armor.verify('pw', '$armorpass$v=99$...'), false);
});

// ─────────────────────────────────────────
// Migration & format detection
// ─────────────────────────────────────────

test('detectAlgorithm identifies formats', () => {
  assert.equal(armor.detectAlgorithm('$armorpass$v=1$alg=scrypt$salt$hash'), 'armorpass');
  assert.equal(
    armor.detectAlgorithm('$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'),
    'bcrypt'
  );
  assert.equal(
    armor.detectAlgorithm('$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA'),
    'argon2'
  );
  assert.equal(armor.detectAlgorithm('$pbkdf2-sha256$i=600000$salt$hash'), 'pbkdf2');
  assert.equal(armor.detectAlgorithm('not-a-hash'), 'unknown');
});

test('verifyAuto works with armorpass hash', async () => {
  const h = await armor.hash('secret');
  assert.equal(await armor.verifyAuto('secret', h), true);
  assert.equal(await armor.verifyAuto('wrong', h), false);
});

test('verifyAuto throws on unknown format', async () => {
  await assert.rejects(
    () => armor.verifyAuto('pw', 'garbage'),
    /Unsupported or unknown hash format/i
  );
});

test('migrate: bcrypt hash → armorpass hash', async (t) => {
  if (!armor.isBcryptAvailable()) {
    t.skip('bcryptjs not installed');
    return;
  }
  const bcrypt = require('bcryptjs');
  const password = 'CorrectHorseBatteryStaple!';
  const oldHash = await bcrypt.hash(password, 10);

  assert.equal(armor.detectAlgorithm(oldHash), 'bcrypt');

  const fail = await armor.migrate('wrong', oldHash);
  assert.equal(fail.migrated, false);
  assert.equal(fail.reason, 'password-mismatch');

  const ok = await armor.migrate(password, oldHash);
  assert.equal(ok.migrated, true);
  assert.equal(ok.algorithm, 'bcrypt');
  assert.equal(ok.reason, 'rehashed');
  assert.ok(armor.isArmorPassHash(ok.hash));
  assert.equal(await armor.verify(password, ok.hash), true);
});

test('migrate: armorpass hash is a no-op if current', async () => {
  const h = await armor.hash('pw');
  const result = await armor.migrate('pw', h);
  assert.equal(result.migrated, false);
  assert.equal(result.reason, 'already-current');
  assert.equal(result.hash, h);
});

test('migrate: armorpass hash with weak params is upgraded', async () => {
  const weak = await armor.hash('pw', { params: { N: 1024 } });
  const result = await armor.migrate('pw', weak);
  assert.equal(result.migrated, true);
  assert.equal(result.algorithm, 'armorpass');
  assert.notEqual(result.hash, weak);
  assert.equal(await armor.verify('pw', result.hash), true);
});