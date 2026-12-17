/**
 * Curated Cybersecurity Study Deck (OWASP Top 10, MITRE ATT&CK, Ports, Crypto, Defense).
 */

export const STUDY_DECK = [
  {
    id: "owasp-a01",
    topic: "OWASP Top 10",
    question: "What is Broken Access Control (A01) and the primary defense against IDOR?",
    answer: "Broken Access Control occurs when users can act outside their intended permissions (e.g., changing ?user_id=101 to 102 — IDOR). Primary defense: deny by default and enforce server-side object-level authorization checks on every request against the authenticated session.",
    choices: [
      "Enforce server-side object-level authorization checks per request",
      "Hide admin links in the frontend navigation bar",
      "Base64-encode the user ID in URL parameters",
      "Use HTTPS only on the login endpoint"
    ],
    correctIndex: 0
  },
  {
    id: "owasp-a03",
    topic: "OWASP Top 10",
    question: "Why do parameterized queries (prepared statements) prevent SQL Injection?",
    answer: "Parameterized queries separate SQL syntax from user-supplied data at the database driver level, so user input is always treated strictly as a literal value and never parsed as SQL commands.",
    choices: [
      "They encrypt the SQL string in transit",
      "They separate SQL code structure from user data bindings",
      "They strip spaces from user inputs in JavaScript",
      "They run queries as a read-only database user"
    ],
    correctIndex: 1
  },
  {
    id: "xss-defense",
    topic: "AppSec",
    question: "Which combination best defends against Stored and Reflected XSS?",
    answer: "Context-aware output encoding (HTML/JS/attribute encoding), safe DOM APIs (textContent instead of innerHTML), HttpOnly cookies, and a strict Content-Security-Policy without 'unsafe-inline'.",
    choices: [
      "Disabling CORS on the API server",
      "Context-aware output encoding + safe DOM APIs + strict CSP",
      "Checking User-Agent headers on every POST request",
      "Hashing form inputs with MD5"
    ],
    correctIndex: 1
  },
  {
    id: "csrf-defense",
    topic: "AppSec",
    question: "How do SameSite cookies and anti-CSRF tokens work together?",
    answer: "SameSite=Lax or Strict stops browsers from sending session cookies on most cross-site POST requests, while unpredictable per-session/per-request CSRF tokens (or custom header checks) block forged state-changing requests.",
    choices: [
      "They compress HTTP payloads",
      "They prevent malicious third-party sites from forging authenticated requests",
      "They replace TLS certificate validation",
      "They hide cookies from browser DevTools"
    ],
    correctIndex: 1
  },
  {
    id: "ssrf-cloud",
    topic: "Cloud & AppSec",
    question: "Why is 169.254.169.254 a high-priority SSRF target in cloud environments?",
    answer: "It is the cloud instance metadata service (IMDS) IP. An attacker exploiting SSRF can query it to steal temporary IAM credentials (mitigated by IMDSv2 requiring session tokens + egress allowlisting).",
    choices: [
      "It is the default DNS root server",
      "It hosts the cloud instance metadata service (IMDS) which can expose IAM credentials",
      "It is the local loopback interface for Docker",
      "It is the SSH bastion port"
    ],
    correctIndex: 1
  },
  {
    id: "crypto-pass",
    topic: "Cryptography",
    question: "Why should passwords be hashed with Argon2id or bcrypt instead of SHA-256?",
    answer: "SHA-256 is designed to be extremely fast (billions of guesses/sec on GPUs). Argon2id and bcrypt are intentionally slow, salted, and (for Argon2id) memory-hard to resist GPU/ASIC brute-force cracking.",
    choices: [
      "SHA-256 is reversible with a public key",
      "Argon2id/bcrypt are salted and computationally/memory expensive to slow brute-force attacks",
      "SHA-256 only hashes ASCII letters",
      "bcrypt automatically encrypts database backups"
    ],
    correctIndex: 1
  },
  {
    id: "jwt-alg-none",
    topic: "Auth & Tokens",
    question: "What is the JWT 'alg: none' vulnerability?",
    answer: "If a server relies on the untrusted JWT header's 'alg' field without enforcing an allowed algorithm list, an attacker can forge an unsigned token with alg='none' and tamper with claims like role='admin'.",
    choices: [
      "The token expires immediately upon issuance",
      "Servers accepting alg='none' skip signature verification and trust forged claims",
      "The token is encrypted with AES-128",
      "The browser deletes the token on refresh"
    ],
    correctIndex: 1
  },
  {
    id: "hmac-purpose",
    topic: "Cryptography",
    question: "What security properties does an HMAC (Hash-based Message Authentication Code) provide?",
    answer: "Data integrity and authenticity (verifying the message wasn't altered and came from someone holding the shared secret key). It does NOT provide confidentiality/encryption.",
    choices: [
      "Confidentiality only",
      "Integrity and authenticity using a shared secret key",
      "Non-repudiation with public-key certificates",
      "Lossless compression"
    ],
    correctIndex: 1
  },
  {
    id: "port-22-443",
    topic: "Networking",
    question: "Which TCP ports correspond to SSH, HTTPS, RDP, and SMB?",
    answer: "SSH = 22, HTTPS = 443, RDP = 3389, SMB = 445. Exposing RDP (3389) or SMB (445) directly to the internet is a frequent ransomware initial-access vector.",
    choices: [
      "21, 80, 3306, 8080",
      "22, 443, 3389, 445",
      "25, 110, 143, 993",
      "53, 67, 123, 161"
    ],
    correctIndex: 1
  },
  {
    id: "mitre-t1110",
    topic: "MITRE ATT&CK",
    question: "In MITRE ATT&CK, what is the difference between Brute Force (T1110) and Password Spraying (T1110.003)?",
    answer: "Classic brute force tries many passwords against one account (triggering lockouts). Password spraying tries a few common passwords across many accounts to stay below account lockout thresholds.",
    choices: [
      "Password spraying tests one or a few passwords across many accounts to evade lockouts",
      "Password spraying only targets SSH keys",
      "Brute force only works offline",
      "There is no difference; both terms are identical"
    ],
    correctIndex: 0
  },
  {
    id: "dns-tunnel",
    topic: "Blue Team & SOC",
    question: "What indicators suggest DNS tunneling or C2 beaconing in network logs?",
    answer: "Unusually long, high-entropy subdomains (e.g., base32/hex encoded payloads), high volume of TXT/NULL queries to a single rare domain, or periodic fixed-interval outbound connections.",
    choices: [
      "High-entropy long subdomains and unusual TXT query volume to an unfamiliar domain",
      "Standard A-record lookups for major CDNs",
      "HTTP 304 Not Modified responses",
      "ICMP echo replies under 64 bytes"
    ],
    correctIndex: 0
  },
  {
    id: "principle-least-priv",
    topic: "Security Architecture",
    question: "How does Defense in Depth differ from Principle of Least Privilege?",
    answer: "Least Privilege limits every user/service to the minimum permissions required for its job. Defense in Depth layers independent controls (WAF, input validation, parameterized queries, least-priv DB user, monitoring) so one failure doesn't cause full compromise.",
    choices: [
      "Least Privilege restricts permissions to the minimum needed; Defense in Depth layers multiple independent controls",
      "Defense in Depth means using one very strong firewall",
      "Least Privilege only applies to root accounts",
      "They are opposite concepts and cannot be combined"
    ],
    correctIndex: 0
  }
];
