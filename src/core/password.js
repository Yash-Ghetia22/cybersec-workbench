/**
 * Password Entropy, Pattern & NIST SP 800-63B Analyzer + CSPRNG Generator.
 * Runs 100% locally in the browser.
 */

const COMMON_WORDS = new Set([
  "password", "admin", "welcome", "qwerty", "letmein", "dragon", "monkey",
  "football", "baseball", "iloveyou", "trustno1", "sunshine", "princess",
  "master", "shadow", "superman", "michael", "charlie", "donald", "ashley",
  "passw0rd", "p@ssword", "123456", "12345678", "123456789", "cyber", "hacker",
  "security", "root", "toor", "guest", "oracle", "changeme", "default"
]);

const KEYBOARD_SEQUENCES = [
  "qwertyuiop", "asdfghjkl", "zxcvbnm",
  "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz"
];

const PASSPHRASE_WORDS = [
  "anchor", "beacon", "cipher", "delta", "ember", "falcon", "granite", "harbor",
  "indigo", "jigsaw", "kestrel", "lantern", "matrix", "nebula", "obsidian", "paragon",
  "quartz", "ravine", "sentinel", "tundra", "uplink", "vertex", "warden", "zenith",
  "bastion", "cobalt", "drifter", "enigma", "fortress", "glacier", "horizon", "impulse",
  "kernel", "lattice", "mirage", "neutron", "outpost", "payload", "quorum", "reactor",
  "sandbox", "token", "umbra", "vector", "whisper", "xenon", "yonder", "zephyr"
];

function normalizeLeet(input) {
  const map = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
  return input.toLowerCase().replace(/[013457@$!]/g, (ch) => map[ch] || ch);
}

/**
 * Compute Shannon entropy (total bits across string length).
 */
export function calculateShannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let perChar = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    perChar -= p * Math.log2(p);
  }
  return Number((perChar * str.length).toFixed(2));
}

/**
 * Format duration in seconds into a readable human string.
 */
export function formatCrackTime(seconds) {
  if (!Number.isFinite(seconds) || seconds <= 0) return "Instant";
  if (seconds < 1) return "< 1 second";
  const units = [
    ["century", 60 * 60 * 24 * 365 * 100],
    ["year", 60 * 60 * 24 * 365],
    ["day", 60 * 60 * 24],
    ["hour", 60 * 60],
    ["minute", 60],
    ["second", 1]
  ];
  for (const [label, size] of units) {
    if (seconds >= size) {
      const val = Math.floor(seconds / size);
      if (val > 1_000_000) return `${val.toExponential(2)} ${label}s`;
      return `${val} ${label}${val === 1 ? "" : "s"}`;
    }
  }
  return "< 1 second";
}

/**
 * Analyze password strength, entropy, patterns, and crack times.
 */
export function analyzePassword(password) {
  if (!password) {
    return {
      empty: true,
      length: 0,
      poolSize: 0,
      poolEntropyBits: 0,
      shannonEntropyBits: 0,
      effectiveBits: 0,
      score: 0,
      rating: "Empty",
      severity: "info",
      findings: [],
      crackTimes: [],
      recommendations: ["Enter a password or passphrase to analyze."]
    };
  }

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigits = /\d/.test(password);
  const hasSymbols = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasSymbols) poolSize += 33;

  const poolEntropyBits = poolSize > 0 ? Number((password.length * Math.log2(poolSize)).toFixed(2)) : 0;
  const shannonEntropyBits = calculateShannonEntropy(password);

  const findings = [];
  let penaltyBits = 0;

  if (password.length < 8) {
    findings.push({ severity: "critical", title: "Too short (< 8 chars)", detail: "NIST SP 800-63B requires at least 8 characters (12+ recommended)." });
    penaltyBits += 20;
  } else if (password.length < 12) {
    findings.push({ severity: "warning", title: "Moderate length (< 12 chars)", detail: "Increase to 12-16+ characters or use a 4+ word passphrase." });
    penaltyBits += 8;
  }

  const lower = password.toLowerCase();
  const deLeet = normalizeLeet(password);
  for (const word of COMMON_WORDS) {
    if (lower.includes(word) || deLeet.includes(word)) {
      findings.push({ severity: "critical", title: `Dictionary / common word ("${word}")`, detail: "Crackers test common words and leetspeak substitutions first." });
      penaltyBits += 28;
      break;
    }
  }

  if (/(.)\1{2,}/.test(password)) {
    findings.push({ severity: "warning", title: "Repeated characters", detail: "Sequences like 'aaa' or '111' drastically reduce search space." });
    penaltyBits += 12;
  }

  for (const seq of KEYBOARD_SEQUENCES) {
    for (let i = 0; i <= seq.length - 4; i++) {
      const sub = seq.slice(i, i + 4);
      const rev = sub.split("").reverse().join("");
      if (lower.includes(sub) || lower.includes(rev)) {
        findings.push({ severity: "warning", title: `Keyboard/alphabet sequence ("${sub}")`, detail: "Predictable sequences are covered early in rule-based attacks." });
        penaltyBits += 14;
        break;
      }
    }
  }

  if (/(19|20)\d{2}/.test(password)) {
    findings.push({ severity: "info", title: "Contains a year pattern", detail: "Years (e.g., 1998, 2026) are common targeted mask additions." });
    penaltyBits += 8;
  }

  const effectiveBits = Math.max(0, Number((Math.min(poolEntropyBits, shannonEntropyBits * 1.35 + 10) - penaltyBits).toFixed(1)));
  const guesses = Math.pow(2, Math.min(effectiveBits, 128));

  const crackTimes = [
    { profile: "Online Throttled (100 guesses/hour)", seconds: (guesses * 0.5) / (100 / 3600) },
    { profile: "Offline Slow Hash — Argon2id / bcrypt (10k/sec)", seconds: (guesses * 0.5) / 10_000 },
    { profile: "Offline Fast Hash — GPU SHA-256 (10B/sec)", seconds: (guesses * 0.5) / 10_000_000_000 }
  ].map((row) => ({ profile: row.profile, estimate: formatCrackTime(row.seconds) }));

  let score = 0;
  let rating = "Very Weak";
  let severity = "critical";
  if (effectiveBits >= 80) {
    score = 5;
    rating = "Very Strong";
    severity = "pass";
  } else if (effectiveBits >= 60) {
    score = 4;
    rating = "Strong";
    severity = "pass";
  } else if (effectiveBits >= 45) {
    score = 3;
    rating = "Fair";
    severity = "warning";
  } else if (effectiveBits >= 28) {
    score = 2;
    rating = "Weak";
    severity = "critical";
  } else {
    score = 1;
    rating = "Very Weak";
    severity = "critical";
  }

  const recommendations = [];
  if (password.length < 14) recommendations.push("Aim for 14+ characters or a 4-5 random word passphrase.");
  if (!hasUpper || !hasLower || !hasDigits || !hasSymbols) {
    recommendations.push("Mix uppercase, lowercase, digits, and symbols—or increase length.");
  }
  if (findings.length === 0) {
    recommendations.push("No obvious structural weaknesses detected. Store in a password manager and enable MFA.");
  }

  return {
    empty: false,
    length: password.length,
    poolSize,
    poolEntropyBits,
    shannonEntropyBits,
    effectiveBits,
    score,
    rating,
    severity,
    classes: { hasLower, hasUpper, hasDigits, hasSymbols },
    findings,
    crackTimes,
    recommendations
  };
}

/**
 * Generate a cryptographically random password using Web Crypto.
 */
export function generateSecurePassword(length = 18, includeSymbols = true) {
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const digits = "23456789";
  const symbols = "!@#$%^&*-_=+?";
  const charset = lower + upper + digits + (includeSymbols ? symbols : "");
  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (val) => charset[val % charset.length]).join("");
}

/**
 * Generate a Diceware-style passphrase using Web Crypto.
 */
export function generatePassphrase(wordCount = 5, separator = "-") {
  const values = new Uint32Array(wordCount);
  crypto.getRandomValues(values);
  return Array.from(values, (v) => PASSPHRASE_WORDS[v % PASSPHRASE_WORDS.length]).join(separator);
}
