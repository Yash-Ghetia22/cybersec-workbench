/**
 * JWT (JSON Web Token) Decoder, Security Auditor & Web Crypto HMAC Verifier.
 */

const SENSITIVE_CLAIM_KEYS = new Set([
  "password", "passwd", "secret", "api_key", "apikey", "private_key",
  "ssn", "credit_card", "pin", "token", "client_secret"
]);

export function base64UrlToBytes(segment) {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function base64UrlDecodeText(segment) {
  const bytes = base64UrlToBytes(segment);
  return new TextDecoder().decode(bytes);
}

export function bytesToBase64Url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function formatEpoch(epochSeconds) {
  if (typeof epochSeconds !== "number" || !Number.isFinite(epochSeconds)) return null;
  const d = new Date(epochSeconds * 1000);
  return `${d.toISOString()} (Local: ${d.toLocaleString()})`;
}

/**
 * Decode and audit a JWT string without sending it anywhere.
 */
export function auditJwt(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const trimmed = (token || "").trim();
  if (!trimmed) {
    return { validStructure: false, error: "Paste a JWT to decode and audit." };
  }

  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    return {
      validStructure: false,
      error: `Expected 3 dot-separated parts (header.payload.signature), got ${parts.length}.`
    };
  }

  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecodeText(parts[0]));
  } catch (err) {
    return { validStructure: false, error: `Invalid Base64URL/JSON in JWT header: ${err.message}` };
  }

  try {
    payload = JSON.parse(base64UrlDecodeText(parts[1]));
  } catch (err) {
    return { validStructure: false, error: `Invalid Base64URL/JSON in JWT payload: ${err.message}` };
  }

  const findings = [];
  const alg = header?.alg;

  if (!alg || String(alg).toLowerCase() === "none") {
    findings.push({
      severity: "critical",
      title: "Insecure 'alg: none' detected",
      detail: "Tokens with alg=none bypass signature verification if the server fails to reject them (CVE-2015-9235 class)."
    });
  } else if (["HS256", "HS384", "HS512"].includes(alg)) {
    findings.push({
      severity: "info",
      title: `Symmetric HMAC algorithm (${alg})`,
      detail: "Ensure the signing secret has high entropy (256+ bits) and servers enforce algorithm allowlists (preventing RS256→HS256 key confusion)."
    });
  }

  if (header?.jwk || header?.jku || header?.x5u) {
    findings.push({
      severity: "warning",
      title: "Embedded/remote key header present (jwk/jku/x5u)",
      detail: "Verify the backend strictly pins trusted keys instead of trusting key URLs/JWKs inside the untrusted token header."
    });
  }

  if (!parts[2]) {
    findings.push({
      severity: "critical",
      title: "Empty signature segment",
      detail: "This token is unsigned and must never be accepted for authentication."
    });
  }

  if (typeof payload.exp !== "number") {
    findings.push({
      severity: "warning",
      title: "Missing 'exp' (expiration) claim",
      detail: "Tokens without expiration remain valid indefinitely unless explicitly revoked."
    });
  } else if (payload.exp <= nowSeconds) {
    findings.push({
      severity: "warning",
      title: "Token is expired",
      detail: `Expired ${Math.floor(nowSeconds - payload.exp)}s ago (${formatEpoch(payload.exp)}).`
    });
  } else if (typeof payload.iat === "number" && payload.exp - payload.iat > 60 * 60 * 24 * 7) {
    findings.push({
      severity: "warning",
      title: "Long-lived access token (> 7 days)",
      detail: "Prefer short-lived access tokens (5–15 minutes) paired with rotating refresh tokens."
    });
  }

  if (typeof payload.nbf === "number" && payload.nbf > nowSeconds) {
    findings.push({
      severity: "info",
      title: "Token not yet active ('nbf' in future)",
      detail: `Valid starting ${formatEpoch(payload.nbf)}.`
    });
  }

  const exposedSensitive = Object.keys(payload || {}).filter((k) =>
    SENSITIVE_CLAIM_KEYS.has(k.toLowerCase())
  );
  if (exposedSensitive.length > 0) {
    findings.push({
      severity: "critical",
      title: `Sensitive claim(s) in plaintext payload: ${exposedSensitive.join(", ")}`,
      detail: "JWT payloads are Base64URL-encoded, NOT encrypted. Anyone with the token can decode these fields."
    });
  }

  if (findings.length === 0) {
    findings.push({
      severity: "pass",
      title: "Baseline structural checks passed",
      detail: "Remember: always verify the cryptographic signature and issuer/audience claims server-side."
    });
  }

  const timestamps = {
    iat: formatEpoch(payload.iat),
    nbf: formatEpoch(payload.nbf),
    exp: formatEpoch(payload.exp)
  };

  return {
    validStructure: true,
    header,
    payload,
    signatureB64Url: parts[2],
    signingInput: `${parts[0]}.${parts[1]}`,
    alg: alg || "missing",
    timestamps,
    findings
  };
}

/**
 * Verify an HS256 / HS384 / HS512 JWT signature using Web Crypto SubtleCrypto.
 */
export async function verifyJwtHmac(token, secret) {
  const parsed = auditJwt(token);
  if (!parsed.validStructure) {
    return { verified: false, reason: parsed.error };
  }

  const hashMap = { HS256: "SHA-256", HS384: "SHA-384", HS512: "SHA-512" };
  const hashName = hashMap[parsed.alg];
  if (!hashName) {
    return {
      verified: false,
      reason: `Signature verification here supports HS256/HS384/HS512; token uses '${parsed.alg}'.`
    };
  }
  if (!secret) {
    return { verified: false, reason: "Enter an HMAC secret to verify the signature." };
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: { name: hashName } },
    false,
    ["verify"]
  );

  const signatureBytes = base64UrlToBytes(parsed.signatureB64Url);
  const dataBytes = encoder.encode(parsed.signingInput);
  const ok = await crypto.subtle.verify("HMAC", key, signatureBytes, dataBytes);
  return {
    verified: ok,
    reason: ok ? `Valid ${parsed.alg} signature.` : `Invalid ${parsed.alg} signature for this secret.`
  };
}

export const SAMPLE_JWTS = {
  validDemo:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdHVkZW50LTAxIiwicm9sZSI6ImFuYWx5c3QiLCJpc3MiOiJjeWJlcnNlYy1sYWIiLCJpYXQiOjE3OTc1MDAwMDAsImV4cCI6MTg5NzUwMDAwMH0.o95n9kI8i4jN4D8yU6-r8d3zQ0v8Y9xK_demoSig",
  algNoneAttack:
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcmFkbWluIiwiYnlwYXNzIjp0cnVlfQ.",
  leakyExpired:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwicGFzc3dvcmQiOiJzM2NyM3QhIiwiYXBpX2tleSI6InNrX2xpdmVfMTIzNCIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxNzAwMDAzNjAwfQ.ZmFrZV9zaWduYXR1cmU"
};
