// Common weak passwords & patterns (small sample — expand as needed)
const COMMON_PASSWORDS = new Set([
  'password', '123456', '123456789', 'qwerty', 'abc123', 'password1',
  'letmein', 'welcome', 'admin', 'iloveyou', 'monkey', 'dragon',
  'football', 'baseball', 'master', 'sunshine', 'princess',
]);

/**
 * Score a password from 0 (very weak) to 4 (very strong).
 * Returns { score, feedback, entropyBits }.
 */
function checkStrength(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return { score: 0, feedback: ['Password is empty'], entropyBits: 0 };
  }

  const feedback = [];
  let score = 0;

  const len = password.length;
  if (len < 8) feedback.push('Use at least 8 characters');
  else if (len >= 12) score += 2;
  else score += 1;

  if (len >= 16) score += 1;

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const variety = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;

  score += Math.max(0, variety - 1);
  if (variety < 3) feedback.push('Mix upper, lower, digits, and symbols');

  if (COMMON_PASSWORDS.has(password.toLowerCase())) {
    return { score: 0, feedback: ['This is a very common password'], entropyBits: 0 };
  }

  if (/(.)\1{2,}/.test(password)) {
    score -= 1;
    feedback.push('Avoid repeating characters');
  }

  if (/(?:abc|bcd|cde|123|234|345|456|567|678|789|qwe|wer|ert)/i.test(password)) {
    score -= 1;
    feedback.push('Avoid sequential characters');
  }

  let charsetSize = 0;
  if (hasLower) charsetSize += 26;
  if (hasUpper) charsetSize += 26;
  if (hasDigit) charsetSize += 10;
  if (hasSymbol) charsetSize += 32;
  const entropyBits = Math.round(len * Math.log2(Math.max(charsetSize, 2)));

  score = Math.max(0, Math.min(4, score));

  if (score >= 4) feedback.push('Strong password');
  else if (score === 3) feedback.push('Good password');
  else if (score === 2) feedback.push('Fair password — consider making it longer');
  else feedback.push('Weak password');

  return { score, feedback, entropyBits };
}

module.exports = { checkStrength };