#!/usr/bin/env python3
"""
CyberSec Workbench CLI (secbench.py)
Zero-dependency Python 3 cybersecurity utility for study, log triage, JWT auditing,
password entropy checks, hashing, and HTTP security header inspections.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

COMMON_WORDS = {
    "password", "admin", "welcome", "qwerty", "letmein", "dragon", "monkey",
    "passw0rd", "p@ssword", "123456", "12345678", "security", "root", "toor",
}
SENSITIVE_CLAIMS = {
    "password", "passwd", "secret", "api_key", "apikey", "private_key",
    "ssn", "credit_card", "pin", "token", "client_secret",
}
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
STATUS_RE = re.compile(r'"\s+([1-5]\d{2})\s+')

ATTACK_RULES = [
    ("SQLI", "critical", "T1190", re.compile(r"(\bunion\s+(all\s+)?select\b|'\s*or\s+1\s*=\s*1|\bsleep\(\d+\)|%27%20or%20)", re.I)),
    ("XSS", "warning", "T1059.007", re.compile(r"(<script\b|onerror\s*=|onload\s*=|javascript:|%3cscript)", re.I)),
    ("LFI", "critical", "T1083", re.compile(r"(\.\.[/\\]|%2e%2e%2f|/etc/passwd|win\.ini)", re.I)),
    ("CMDI", "critical", "T1059", re.compile(r"(;\s*(cat|id|whoami|uname|curl|wget|bash|sh)\b|\|\s*(whoami|id|cat)\b)", re.I)),
    ("SSRF", "critical", "T1552.005", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|latest/meta-data)", re.I)),
    ("SCANNER", "info", "T1595.002", re.compile(r"(sqlmap|nikto|nmap|gobuster|nuclei|/\.env\b|/\.git/config)", re.I)),
]


def shannon_entropy(text: str) -> float:
    """Compute total Shannon entropy in bits."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    per_char = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return round(per_char * n, 2)


def analyze_password(password: str) -> dict[str, Any]:
    """Analyze password entropy, character classes, and common weaknesses."""
    if not password:
        return {"length": 0, "effective_bits": 0.0, "rating": "Empty", "findings": []}

    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33

    pool_bits = round(len(password) * math.log2(pool), 2) if pool else 0.0
    shan_bits = shannon_entropy(password)
    findings: list[str] = []
    penalty = 0

    if len(password) < 8:
        findings.append("Too short (< 8 characters; NIST SP 800-63B minimum is 8).")
        penalty += 20
    elif len(password) < 12:
        findings.append("Moderate length (< 12 characters); consider 14+ chars.")
        penalty += 8

    lower = password.lower()
    if any(w in lower for w in COMMON_WORDS):
        findings.append("Contains a common dictionary password.")
        penalty += 28
    if re.search(r"(.)\1{2,}", password):
        findings.append("Contains 3+ repeated consecutive characters.")
        penalty += 12

    effective = max(0.0, round(min(pool_bits, shan_bits * 1.35 + 10) - penalty, 1))
    if effective >= 80:
        rating = "Very Strong"
    elif effective >= 60:
        rating = "Strong"
    elif effective >= 45:
        rating = "Fair"
    elif effective >= 28:
        rating = "Weak"
    else:
        rating = "Very Weak"

    return {
        "length": len(password),
        "pool_size": pool,
        "pool_entropy_bits": pool_bits,
        "shannon_entropy_bits": shan_bits,
        "effective_bits": effective,
        "rating": rating,
        "findings": findings,
    }


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def audit_jwt(token: str, secret: str | None = None, now: int | None = None) -> dict[str, Any]:
    """Decode, audit, and optionally verify an HS256/384/512 JWT."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"Expected 3 dot-separated JWT parts, got {len(parts)}.")

    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    now_ts = int(time.time()) if now is None else now
    findings: list[dict[str, str]] = []

    alg = str(header.get("alg", ""))
    if not alg or alg.lower() == "none":
        findings.append({"severity": "critical", "title": "Insecure alg='none' detected"})
    if not parts[2]:
        findings.append({"severity": "critical", "title": "Empty signature segment"})
    if "exp" not in payload or not isinstance(payload["exp"], (int, float)):
        findings.append({"severity": "warning", "title": "Missing 'exp' expiration claim"})
    elif payload["exp"] <= now_ts:
        findings.append({"severity": "warning", "title": "Token is expired"})

    exposed = [k for k in payload if str(k).lower() in SENSITIVE_CLAIMS]
    if exposed:
        findings.append({"severity": "critical", "title": f"Sensitive payload claim(s): {', '.join(exposed)}"})

    verified: bool | None = None
    if secret is not None:
        hash_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
        if alg not in hash_map:
            verified = False
        else:
            signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
            expected = hmac.new(secret.encode("utf-8"), signing_input, hash_map[alg]).digest()
            actual = _b64url_decode(parts[2])
            verified = hmac.compare_digest(expected, actual)

    return {
        "header": header,
        "payload": payload,
        "alg": alg or "missing",
        "findings": findings,
        "signature_verified": verified,
    }


def compute_digest(text: str, algorithm: str = "sha256", secret: str | None = None) -> dict[str, str]:
    """Compute a standard hash digest and optional HMAC-SHA256."""
    algo = algorithm.lower().replace("-", "")
    if algo not in {"sha1", "sha256", "sha384", "sha512", "md5"}:
        raise ValueError(f"Unsupported digest algorithm: {algorithm}")
    digest = hashlib.new(algo, text.encode("utf-8")).hexdigest()
    result = {"algorithm": algo.upper(), "digest": digest}
    if secret is not None:
        result["hmac_sha256"] = hmac.new(secret.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()
    return result


def analyze_logs(raw_text: str) -> dict[str, Any]:
    """Parse log lines, extract IOCs, and flag attack patterns."""
    lines = [line for line in raw_text.splitlines() if line.strip()]
    ip_counts: Counter[str] = Counter()
    auth_fails: Counter[str] = Counter()
    urls: set[str] = set()
    status_buckets = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
    findings: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        ips = IPV4_RE.findall(line)
        for ip in ips:
            ip_counts[ip] += 1
        for u in URL_RE.findall(line):
            urls.add(u)

        st_match = STATUS_RE.search(line)
        if st_match:
            code = int(st_match.group(1))
            bucket = f"{code // 100}xx"
            if bucket in status_buckets:
                status_buckets[bucket] += 1
            if code in (401, 403) and ips:
                auth_fails[ips[0]] += 1

        if re.search(r"failed password|invalid user|authentication failure", line, re.I) and ips:
            auth_fails[ips[0]] += 1

        decoded = urllib.parse.unquote_plus(line)
        for rule_id, severity, mitre, pattern in ATTACK_RULES:
            if pattern.search(line) or pattern.search(decoded):
                findings.append({
                    "line": idx,
                    "id": rule_id,
                    "severity": severity,
                    "mitre": mitre,
                    "ip": ips[0] if ips else "unknown",
                    "excerpt": line[:180],
                })

    for ip, count in auth_fails.items():
        if count >= 3:
            findings.append({
                "line": "-",
                "id": "BRUTE_FORCE",
                "severity": "critical",
                "mitre": "T1110",
                "ip": ip,
                "excerpt": f"{count} auth/401/403 failures from {ip}",
            })

    return {
        "line_count": len(lines),
        "unique_ips": [ip for ip, _ in ip_counts.most_common()],
        "top_ips": [{"ip": ip, "count": cnt} for ip, cnt in ip_counts.most_common(10)],
        "urls": sorted(urls),
        "status_buckets": status_buckets,
        "findings": findings,
    }


def audit_headers(raw_headers: str) -> dict[str, Any]:
    """Score HTTP security headers and highlight missing/weak controls."""
    parsed: dict[str, str] = {}
    for line in raw_headers.splitlines():
        if ":" not in line or line.lower().startswith("http/"):
            continue
        k, v = line.split(":", 1)
        parsed[k.strip().lower()] = v.strip()

    score = 0
    checks: list[dict[str, str]] = []

    csp = parsed.get("content-security-policy")
    if csp:
        pts = 25
        if "'unsafe-inline'" in csp.lower():
            pts -= 10
        if "'unsafe-eval'" in csp.lower():
            pts -= 8
        pts = max(0, pts)
        score += pts
        checks.append({"header": "Content-Security-Policy", "status": f"{pts}/25", "value": csp})
    else:
        checks.append({"header": "Content-Security-Policy", "status": "Missing (0/25)", "value": ""})

    hsts = parsed.get("strict-transport-security")
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        pts = 20 if (m and int(m.group(1)) >= 31536000) else 12
        score += pts
        checks.append({"header": "Strict-Transport-Security", "status": f"{pts}/20", "value": hsts})
    else:
        checks.append({"header": "Strict-Transport-Security", "status": "Missing (0/20)", "value": ""})

    if parsed.get("x-content-type-options", "").lower() == "nosniff":
        score += 15
        checks.append({"header": "X-Content-Type-Options", "status": "15/15", "value": "nosniff"})
    else:
        checks.append({"header": "X-Content-Type-Options", "status": "Missing (0/15)", "value": ""})

    xfo = parsed.get("x-frame-options", "")
    if (csp and "frame-ancestors" in csp.lower()) or xfo.lower() in {"deny", "sameorigin"}:
        score += 15
        checks.append({"header": "Clickjacking Defense", "status": "15/15", "value": xfo or "CSP frame-ancestors"})
    else:
        checks.append({"header": "Clickjacking Defense", "status": "Missing (0/15)", "value": ""})

    ref = parsed.get("referrer-policy", "")
    if ref and "unsafe-url" not in ref.lower():
        score += 10
        checks.append({"header": "Referrer-Policy", "status": "10/10", "value": ref})
    else:
        checks.append({"header": "Referrer-Policy", "status": "Missing/Weak (0/10)", "value": ref})

    perm = parsed.get("permissions-policy", "")
    if perm:
        score += 10
        checks.append({"header": "Permissions-Policy", "status": "10/10", "value": perm})
    else:
        checks.append({"header": "Permissions-Policy", "status": "Missing (0/10)", "value": ""})

    if "server" not in parsed and "x-powered-by" not in parsed:
        score += 5

    grade = "F"
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"

    return {"score": score, "grade": grade, "checks": checks}


def fetch_url_headers(url: str) -> str:
    """Fetch HTTP response headers from a target URL using HEAD then GET fallback."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "CyberSec-Workbench/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    except urllib.error.HTTPError as err:
        return "\n".join(f"{k}: {v}" for k, v in err.headers.items())


def main(argv: list[str] | None = None) -> int:
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument("--json", action="store_true", help="Output structured JSON")

    parser = argparse.ArgumentParser(description="CyberSec Workbench CLI", parents=[json_parent])
    sub = parser.add_subparsers(dest="command", required=True)

    p_pw = sub.add_parser("password", parents=[json_parent], help="Analyze password entropy and weaknesses")
    p_pw.add_argument("value", help="Password string to analyze")

    p_jwt = sub.add_parser("jwt", parents=[json_parent], help="Decode and audit a JWT")
    p_jwt.add_argument("token", help="JWT string")
    p_jwt.add_argument("--secret", help="Optional HMAC secret to verify HS256/384/512")

    p_hash = sub.add_parser("hash", parents=[json_parent], help="Compute hash digest and optional HMAC-SHA256")
    p_hash.add_argument("text", help="Text to hash")
    p_hash.add_argument("--alg", default="sha256", help="Hash algorithm (sha1, sha256, sha384, sha512, md5)")
    p_hash.add_argument("--secret", help="Optional HMAC-SHA256 secret")

    p_logs = sub.add_parser("logs", parents=[json_parent], help="Analyze a log file for IOCs and attacks")
    p_logs.add_argument("file", type=Path, help="Path to log file")

    p_hdr = sub.add_parser("headers", parents=[json_parent], help="Audit HTTP security headers from a file or URL")
    grp = p_hdr.add_mutually_exclusive_group(required=True)
    grp.add_argument("--file", type=Path, help="File containing raw HTTP headers")
    grp.add_argument("--url", help="Target HTTPS URL to inspect")

    args = parser.parse_args(argv)

    if args.command == "password":
        res = analyze_password(args.value)
    elif args.command == "jwt":
        res = audit_jwt(args.token, secret=args.secret)
    elif args.command == "hash":
        res = compute_digest(args.text, algorithm=args.alg, secret=args.secret)
    elif args.command == "logs":
        res = analyze_logs(args.file.read_text(encoding="utf-8", errors="replace"))
    elif args.command == "headers":
        raw = fetch_url_headers(args.url) if args.url else args.file.read_text(encoding="utf-8", errors="replace")
        res = audit_headers(raw)
    else:
        return 1

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
