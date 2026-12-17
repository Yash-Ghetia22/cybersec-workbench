# CyberSec Workbench

A privacy-first **Cybersecurity Study & Analysis Workbench** with both a **100% client-side Web App** (live on GitHub Pages) and a **zero-dependency Python 3 CLI** (`secbench.py`).

All browser analysis runs locally via the Web Crypto API (`crypto.subtle` / `crypto.getRandomValues`)—passwords, JWTs, logs, and headers never leave your device.

**Live Web App:** https://yash-ghetia22.github.io/cybersec-workbench/

## Features

### Web Workbench (`index.html` + `src/`)
1. **Password & Entropy Lab** — Calculates character-pool entropy, Shannon entropy, NIST SP 800-63B length/pattern checks, brute-force crack-time estimates across 3 threat models, plus CSPRNG password & passphrase generators.
2. **JWT Inspector & Security Auditor** — Decodes Base64URL header/payload, detects `alg: none`, empty signatures, missing/expired `exp`, and sensitive plaintext claims, and verifies HS256/HS384/HS512 signatures via Web Crypto.
3. **Crypto, Hash ID & Encoding Lab** — Computes SHA-1/256/384/512 digests and HMAC-SHA256, identifies unknown hash formats (MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2), and encodes/decodes Base64, Base64URL, Hex, URL, HTML Entities, and Binary.
4. **Log & IOC Threat Analyzer** — Parses Apache/Nginx/SSH logs, extracts unique IPs and URLs, detects SQLi, XSS, LFI/Path Traversal, Command Injection, SSRF metadata probes, scanners, and brute-force bursts mapped to MITRE ATT&CK, and exports IOC reports as JSON/CSV.
5. **HTTP Security Headers & CSP Auditor** — Grades response headers (`A+` to `F`) across CSP, HSTS, `X-Content-Type-Options`, Clickjacking defenses, `Referrer-Policy`, `Permissions-Policy`, server banner leaks, and `Set-Cookie` security flags.
6. **Study Deck & Quiz Mode** — Interactive flashcards and multiple-choice quiz covering OWASP Top 10, MITRE ATT&CK, Cryptography, and Common Ports.

### Python 3 CLI (`secbench.py`)
Run security checks directly from your terminal with zero third-party packages:

```bash
# Password entropy check
python secbench.py password "Tr0ub4dor&3"

# JWT decode + HMAC verification
python secbench.py jwt "<token>" --secret "my-secret"

# SHA-256 + HMAC-SHA256
python secbench.py hash "hello world" --alg sha256 --secret "key"

# Analyze web/auth log file for IOCs & attack signatures
python secbench.py logs access.log

# Audit HTTP security headers on a live site
python secbench.py headers --url https://example.com
```

## Local Development & Testing

```bash
# 1. Run Python unit tests
python -m unittest discover -s tests -v

# 2. Launch the web workbench locally
python -m http.server 8080
# Open http://localhost:8080
```

## Project Structure

```text
cybersec-workbench/
├── index.html                  # Responsive single-page workbench UI
├── styles.css                  # Dark-theme high-contrast styling
├── secbench.py                 # Zero-dependency Python 3 CLI toolkit
├── src/
│   ├── app.js                  # UI wiring & XSS-safe DOM rendering
│   └── core/
│       ├── password.js         # Entropy, pattern checks & CSPRNG generator
│       ├── jwt.js              # JWT decoder, auditor & Web Crypto HMAC verify
│       ├── crypto.js           # SHA/HMAC, hash identifier & codecs
│       ├── logs.js             # Log parser, attack signatures & CSV export
│       ├── headers.js          # HTTP security headers & CSP grader
│       └── study.js            # Curated cybersecurity study deck
├── tests/
│   └── test_secbench.py        # Python CLI & analyzer unit tests
└── .github/workflows/
    └── ci-deploy.yml           # CI tests + GitHub Pages deployment
```
