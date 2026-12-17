import base64
import hashlib
import hmac
import json
import unittest

import secbench


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_hs256_jwt(header: dict, payload: dict, secret: str) -> str:
    h = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), f"{h}.{p}".encode("utf-8"), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64u(sig)}"


class TestSecBench(unittest.TestCase):
    def test_password_weak_vs_strong(self):
        weak = secbench.analyze_password("password123")
        self.assertLess(weak["effective_bits"], 40)
        self.assertIn(weak["rating"], {"Very Weak", "Weak"})
        self.assertTrue(any("common" in f.lower() for f in weak["findings"]))

        strong = secbench.analyze_password("K9#vQ2!mLp7$zRx4@Wb8")
        self.assertGreaterEqual(strong["effective_bits"], 80)
        self.assertEqual(strong["rating"], "Very Strong")

    def test_jwt_audit_and_hmac_verification(self):
        secret = "super-secret-lab-key"
        tok = _make_hs256_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": 2000000000}, secret)
        good = secbench.audit_jwt(tok, secret=secret, now=1700000000)
        self.assertTrue(good["signature_verified"])
        self.assertEqual(good["findings"], [])

        bad_sig = secbench.audit_jwt(tok, secret="wrong-key", now=1700000000)
        self.assertFalse(bad_sig["signature_verified"])

        alg_none = f"{_b64u(b'{\"alg\":\"none\"}')}.{_b64u(b'{\"sub\":\"admin\",\"password\":\"123\"}')}."
        vuln = secbench.audit_jwt(alg_none, now=1700000000)
        titles = " ".join(f["title"] for f in vuln["findings"])
        self.assertIn("alg='none'", titles)
        self.assertIn("password", titles)

    def test_compute_digest_and_hmac(self):
        res = secbench.compute_digest("hello", algorithm="sha256", secret="key")
        self.assertEqual(
            res["digest"],
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )
        self.assertEqual(len(res["hmac_sha256"]), 64)

    def test_log_ioc_and_attack_detection(self):
        sample_log = "\n".join([
            '203.0.113.10 - - [18/Dec/2026:03:10:01 +0530] "GET /item?id=1%27%20OR%201=1-- HTTP/1.1" 500 200 "-" "sqlmap/1.8"',
            '203.0.113.10 - - [18/Dec/2026:03:10:02 +0530] "GET /dl?f=../../etc/passwd HTTP/1.1" 403 100 "-" "curl"',
            '198.51.100.5 - - [18/Dec/2026:03:10:03 +0530] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 100 "-" "Mozilla"',
            '185.220.101.4 - - [18/Dec/2026:03:10:04 +0530] "POST /login HTTP/1.1" 401 90 "-" "py"',
            '185.220.101.4 - - [18/Dec/2026:03:10:05 +0530] "POST /login HTTP/1.1" 401 90 "-" "py"',
            '185.220.101.4 - - [18/Dec/2026:03:10:06 +0530] "POST /login HTTP/1.1" 401 90 "-" "py"',
        ])
        report = secbench.analyze_logs(sample_log)
        ids = {f["id"] for f in report["findings"]}
        self.assertTrue({"SQLI", "LFI", "XSS", "SCANNER", "BRUTE_FORCE"}.issubset(ids))
        self.assertIn("203.0.113.10", report["unique_ips"])

    def test_security_headers_grading(self):
        hardened = "\n".join([
            "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "Referrer-Policy: strict-origin-when-cross-origin",
            "Permissions-Policy: camera=()",
        ])
        res = secbench.audit_headers(hardened)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")

        weak = "Server: Apache/2.4\nX-Powered-By: PHP"
        res_weak = secbench.audit_headers(weak)
        self.assertEqual(res_weak["score"], 0)
        self.assertEqual(res_weak["grade"], "F")

    def test_cli_entry_points(self):
        import subprocess
        import sys

        proc = subprocess.run(
            [sys.executable, "secbench.py", "password", "K9#vQ2!mLp7$zRx4@Wb8", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["rating"], "Very Strong")


if __name__ == "__main__":
    unittest.main()
