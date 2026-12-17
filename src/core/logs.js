/**
 * Log & IOC (Indicator of Compromise) Threat Analyzer.
 * Extracts IPs, URLs, HTTP status stats, and flags common attack signatures.
 */

const ATTACK_SIGNATURES = [
  {
    id: "SQLI",
    name: "SQL Injection Attempt",
    severity: "critical",
    mitre: "T1190 (Exploit Public-Facing App)",
    pattern: /(\bunion\s+(all\s+)?select\b|'\s*or\s+1\s*=\s*1|\bsleep\(\d+\)|\bbenchmark\(|--\s*$|%27%20or%20)/i
  },
  {
    id: "XSS",
    name: "Cross-Site Scripting (XSS) Probe",
    severity: "warning",
    mitre: "T1059.007 (JavaScript Execution)",
    pattern: /(<script\b|onerror\s*=|onload\s*=|javascript:|%3cscript)/i
  },
  {
    id: "LFI",
    name: "Path Traversal / LFI Probe",
    severity: "critical",
    mitre: "T1083 / T1190 (File & Directory Discovery)",
    pattern: /(\.\.[/\\]|%2e%2e%2f|%2e%2e\/|\/etc\/passwd|boot\.ini|win\.ini)/i
  },
  {
    id: "CMDI",
    name: "OS Command Injection Probe",
    severity: "critical",
    mitre: "T1059 (Command & Scripting Interpreter)",
    pattern: /(;\s*(cat|id|whoami|uname|curl|wget|bash|sh)\b|\|\s*(whoami|id|cat)\b|`[^`]+`|\$\([^)]+\))/i
  },
  {
    id: "SSRF",
    name: "Cloud Metadata / SSRF Probe",
    severity: "critical",
    mitre: "T1552.005 (Cloud Instance Metadata API)",
    pattern: /(169\.254\.169\.254|metadata\.google\.internal|latest\/meta-data)/i
  },
  {
    id: "SCANNER",
    name: "Automated Vulnerability Scanner / Recon",
    severity: "info",
    mitre: "T1595.002 (Vulnerability Scanning)",
    pattern: /(sqlmap|nikto|nmap|wpscan|dirbuster|gobuster|nuclei|masscan|\/\.env\b|\/\.git\/config|\/wp-login\.php)/i
  }
];

const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const URL_REGEX = /\bhttps?:\/\/[^\s"'<>]+/gi;
const STATUS_REGEX = /"\s+([1-5]\d{2})\s+/;

export function analyzeLogs(rawText) {
  const lines = (rawText || "").split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0) {
    return {
      lineCount: 0,
      uniqueIps: [],
      topIps: [],
      urls: [],
      statusBuckets: {},
      findings: []
    };
  }

  const ipCounts = new Map();
  const authFailByIp = new Map();
  const urlSet = new Set();
  const statusBuckets = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
  const findings = [];

  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    const ips = line.match(IPV4_REGEX) || [];
    for (const ip of ips) {
      ipCounts.set(ip, (ipCounts.get(ip) || 0) + 1);
    }

    const urls = line.match(URL_REGEX) || [];
    for (const u of urls) urlSet.add(u);

    const statusMatch = line.match(STATUS_REGEX);
    if (statusMatch) {
      const code = Number(statusMatch[1]);
      const bucket = `${Math.floor(code / 100)}xx`;
      if (statusBuckets[bucket] !== undefined) statusBuckets[bucket] += 1;
      if ((code === 401 || code === 403) && ips[0]) {
        authFailByIp.set(ips[0], (authFailByIp.get(ips[0]) || 0) + 1);
      }
    }

    if (/failed password|invalid user|authentication failure/i.test(line) && ips[0]) {
      authFailByIp.set(ips[0], (authFailByIp.get(ips[0]) || 0) + 1);
    }

    let decodedLine = line;
    try {
      decodedLine = decodeURIComponent(line.replace(/\+/g, " "));
    } catch {
      decodedLine = line;
    }

    for (const sig of ATTACK_SIGNATURES) {
      if (sig.pattern.test(line) || sig.pattern.test(decodedLine)) {
        findings.push({
          line: lineNo,
          id: sig.id,
          name: sig.name,
          severity: sig.severity,
          mitre: sig.mitre,
          ip: ips[0] || "unknown",
          excerpt: line.slice(0, 180)
        });
      }
    }
  });

  for (const [ip, failCount] of authFailByIp.entries()) {
    if (failCount >= 3) {
      findings.push({
        line: "-",
        id: "BRUTE_FORCE",
        name: `Possible Brute-Force / Credential Stuffing (${failCount} failed attempts)`,
        severity: "critical",
        mitre: "T1110 (Brute Force)",
        ip,
        excerpt: `${failCount} authentication/401/403 failures attributed to ${ip}`
      });
    }
  }

  const topIps = Array.from(ipCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([ip, count]) => ({ ip, count }));

  return {
    lineCount: lines.length,
    uniqueIps: topIps.map((x) => x.ip),
    topIps,
    urls: Array.from(urlSet),
    statusBuckets,
    findings
  };
}

export function exportFindingsCsv(report) {
  const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [["line", "id", "severity", "mitre", "ip", "name", "excerpt"]];
  for (const f of report.findings) {
    rows.push([f.line, f.id, f.severity, f.mitre, f.ip, f.name, f.excerpt]);
  }
  return rows.map((r) => r.map(esc).join(",")).join("\n");
}

export const SAMPLE_ATTACK_LOG = [
  '192.168.1.44 - - [18/Dec/2026:03:10:01 +0530] "GET /index.html HTTP/1.1" 200 1842 "-" "Mozilla/5.0"',
  '203.0.113.77 - - [18/Dec/2026:03:10:04 +0530] "GET /products?id=1%27%20OR%201=1-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"',
  '203.0.113.77 - - [18/Dec/2026:03:10:06 +0530] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 287 "-" "curl/8.4.0"',
  '198.51.100.19 - - [18/Dec/2026:03:10:09 +0530] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 1204 "-" "Mozilla/5.0"',
  '198.51.100.19 - - [18/Dec/2026:03:10:11 +0530] "GET /proxy?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1" 403 198 "-" "python-requests/2.32"',
  '185.220.101.4 - - [18/Dec/2026:03:10:14 +0530] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.32"',
  '185.220.101.4 - - [18/Dec/2026:03:10:15 +0530] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.32"',
  '185.220.101.4 - - [18/Dec/2026:03:10:16 +0530] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.32"',
  '185.220.101.4 sshd[2411]: Failed password for invalid user admin from 185.220.101.4 port 55212 ssh2',
  '45.155.205.91 - - [18/Dec/2026:03:10:20 +0530] "GET /.env HTTP/1.1" 404 162 "-" "nuclei/3.1"'
].join("\n");
