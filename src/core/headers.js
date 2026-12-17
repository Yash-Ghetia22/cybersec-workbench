/**
 * HTTP Security Headers & Content-Security-Policy (CSP) Auditor.
 */

export function parseRawHeaders(rawText) {
  const headers = new Map();
  const cookies = [];
  const lines = (rawText || "").split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || /^HTTP\/\d/i.test(trimmed)) continue;
    const idx = trimmed.indexOf(":");
    if (idx === -1) continue;
    const key = trimmed.slice(0, idx).trim().toLowerCase();
    const val = trimmed.slice(idx + 1).trim();
    if (key === "set-cookie") {
      cookies.push(val);
    } else {
      headers.set(key, val);
    }
  }
  return { headers, cookies };
}

export function auditSecurityHeaders(rawText) {
  const { headers, cookies } = parseRawHeaders(rawText);
  if (headers.size === 0 && cookies.length === 0) {
    return { empty: true, score: 0, grade: "-", checks: [] };
  }

  let score = 0;
  const maxScore = 100;
  const checks = [];

  // 1. Content-Security-Policy (25 pts)
  const csp = headers.get("content-security-policy");
  if (!csp) {
    checks.push({
      header: "Content-Security-Policy",
      severity: "critical",
      status: "Missing (0/25)",
      detail: "Add a strict CSP to mitigate XSS and data injection attacks."
    });
  } else {
    let cspPts = 25;
    const issues = [];
    if (/'unsafe-inline'/i.test(csp)) {
      cspPts -= 10;
      issues.push("uses 'unsafe-inline'");
    }
    if (/'unsafe-eval'/i.test(csp)) {
      cspPts -= 8;
      issues.push("uses 'unsafe-eval'");
    }
    if (/:\s*\*|\s\*\s|;\s*\*/.test(csp)) {
      cspPts -= 7;
      issues.push("contains wildcard '*' source");
    }
    if (!/object-src\s+['"]?none['"]?/i.test(csp)) {
      cspPts -= 3;
      issues.push("missing object-src 'none'");
    }
    if (!/base-uri/i.test(csp)) {
      cspPts -= 2;
      issues.push("missing base-uri");
    }
    cspPts = Math.max(0, cspPts);
    score += cspPts;
    checks.push({
      header: "Content-Security-Policy",
      severity: issues.length === 0 ? "pass" : "warning",
      status: `${issues.length === 0 ? "Strong" : "Weakened"} (${cspPts}/25)`,
      detail: issues.length === 0 ? csp : `Issues: ${issues.join(", ")}.`
    });
  }

  // 2. Strict-Transport-Security (20 pts)
  const hsts = headers.get("strict-transport-security");
  if (!hsts) {
    checks.push({
      header: "Strict-Transport-Security",
      severity: "critical",
      status: "Missing (0/20)",
      detail: "Enforce HTTPS with max-age=31536000; includeSubDomains."
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const strong = maxAge >= 31536000;
    const pts = strong ? 20 : 12;
    score += pts;
    checks.push({
      header: "Strict-Transport-Security",
      severity: strong ? "pass" : "warning",
      status: `${strong ? "Strong" : "Short max-age"} (${pts}/20)`,
      detail: hsts
    });
  }

  // 3. X-Content-Type-Options (15 pts)
  const xcto = headers.get("x-content-type-options");
  if (xcto && xcto.toLowerCase() === "nosniff") {
    score += 15;
    checks.push({ header: "X-Content-Type-Options", severity: "pass", status: "Pass (15/15)", detail: "nosniff prevents MIME-type sniffing." });
  } else {
    checks.push({ header: "X-Content-Type-Options", severity: "warning", status: "Missing/Invalid (0/15)", detail: "Set X-Content-Type-Options: nosniff." });
  }

  // 4. Clickjacking protection: X-Frame-Options or CSP frame-ancestors (15 pts)
  const xfo = headers.get("x-frame-options");
  const hasFrameAncestors = csp && /frame-ancestors\s+/i.test(csp);
  if (hasFrameAncestors || (xfo && /^(deny|sameorigin)$/i.test(xfo))) {
    score += 15;
    checks.push({
      header: "Clickjacking Defense",
      severity: "pass",
      status: "Pass (15/15)",
      detail: hasFrameAncestors ? "Protected via CSP frame-ancestors." : `Protected via X-Frame-Options: ${xfo}.`
    });
  } else {
    checks.push({
      header: "Clickjacking Defense",
      severity: "warning",
      status: "Missing (0/15)",
      detail: "Set CSP frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY."
    });
  }

  // 5. Referrer-Policy (10 pts)
  const refPol = headers.get("referrer-policy");
  if (refPol && !/unsafe-url/i.test(refPol)) {
    score += 10;
    checks.push({ header: "Referrer-Policy", severity: "pass", status: "Pass (10/10)", detail: refPol });
  } else {
    checks.push({ header: "Referrer-Policy", severity: "info", status: "Missing/Unsafe (0/10)", detail: "Recommended: strict-origin-when-cross-origin or no-referrer." });
  }

  // 6. Permissions-Policy (10 pts)
  const permPol = headers.get("permissions-policy");
  if (permPol) {
    score += 10;
    checks.push({ header: "Permissions-Policy", severity: "pass", status: "Pass (10/10)", detail: permPol });
  } else {
    checks.push({ header: "Permissions-Policy", severity: "info", status: "Missing (0/10)", detail: "Restrict browser features like camera=(), microphone=(), geolocation=()." });
  }

  // 7. Cookie flags / Info disclosure (5 pts bonus if no leaks)
  const leakyServer = headers.get("x-powered-by") || headers.get("server");
  if (!leakyServer) {
    score += 5;
  } else {
    checks.push({
      header: "Server Banner Disclosure",
      severity: "info",
      status: "Version/Stack Exposed",
      detail: `Header exposes '${leakyServer}'. Strip X-Powered-By / detailed Server banners.`
    });
  }

  for (const cookie of cookies) {
    const missing = [];
    if (!/;\s*httponly\b/i.test(cookie)) missing.push("HttpOnly");
    if (!/;\s*secure\b/i.test(cookie)) missing.push("Secure");
    if (!/;\s*samesite=/i.test(cookie)) missing.push("SameSite");
    if (missing.length > 0) {
      score = Math.max(0, score - 5);
      checks.push({
        header: "Set-Cookie Flags",
        severity: "warning",
        status: `Missing ${missing.join(", ")}`,
        detail: cookie.split(";")[0]
      });
    }
  }

  let grade = "F";
  if (score >= 95) grade = "A+";
  else if (score >= 85) grade = "A";
  else if (score >= 70) grade = "B";
  else if (score >= 55) grade = "C";
  else if (score >= 40) grade = "D";

  return {
    empty: false,
    score: Math.min(maxScore, score),
    grade,
    checks
  };
}

export const SAMPLE_HEADERS = {
  weak: [
    "HTTP/1.1 200 OK",
    "Server: Apache/2.4.49 (Ubuntu)",
    "X-Powered-By: PHP/8.1.2",
    "Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'",
    "Set-Cookie: sessionid=abc123; Path=/"
  ].join("\n"),
  hardened: [
    "HTTP/2 200 OK",
    "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY",
    "Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "Set-Cookie: __Host-sid=xyz789; Path=/; HttpOnly; Secure; SameSite=Strict"
  ].join("\n")
};
