/**
 * Cryptographic Hashing (Web Crypto), Hash Format Identification & Encoding Lab.
 */

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

export async function digestText(text, algorithm = "SHA-256") {
  const data = new TextEncoder().encode(text);
  const buf = await crypto.subtle.digest(algorithm, data);
  return bytesToHex(new Uint8Array(buf));
}

export async function hmacSha256(text, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: { name: "SHA-256" } },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(text));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Identify common cryptographic hash formats and note security posture.
 */
export function identifyHash(rawHash) {
  const h = (rawHash || "").trim();
  if (!h) return [];

  const matches = [];
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(h)) {
    matches.push({ name: "bcrypt", security: "Strong (adaptive salted password hash)", severity: "pass" });
  }
  if (/^\$argon2(id|i|d)\$/.test(h)) {
    matches.push({ name: "Argon2", security: "Recommended (memory-hard password hash)", severity: "pass" });
  }
  if (/^\$scrypt\$/.test(h)) {
    matches.push({ name: "scrypt", security: "Strong (memory-hard password hash)", severity: "pass" });
  }
  if (/^[a-fA-F0-9]{32}$/.test(h)) {
    matches.push({ name: "MD5 (128-bit) or NTLM", security: "Broken for collisions & passwords (unsalted, ultra-fast)", severity: "critical" });
  }
  if (/^[a-fA-F0-9]{40}$/.test(h)) {
    matches.push({ name: "SHA-1 (160-bit) or MySQL5 (*sha1)", security: "Deprecated for signatures/passwords (collision attacks exist)", severity: "warning" });
  }
  if (/^[a-fA-F0-9]{64}$/.test(h)) {
    matches.push({ name: "SHA-256 / SHA3-256 (256-bit)", security: "Strong for integrity/HMAC; too fast alone for passwords", severity: "info" });
  }
  if (/^[a-fA-F0-9]{96}$/.test(h)) {
    matches.push({ name: "SHA-384 (384-bit)", security: "Strong cryptographic digest", severity: "info" });
  }
  if (/^[a-fA-F0-9]{128}$/.test(h)) {
    matches.push({ name: "SHA-512 / SHA3-512 (512-bit)", security: "Strong cryptographic digest", severity: "info" });
  }

  if (matches.length === 0) {
    matches.push({ name: "Unknown / Custom Format", security: `Length ${h.length} chars did not match standard digest signatures.`, severity: "info" });
  }
  return matches;
}

export function transformEncoding(input, codec, mode) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  if (codec === "base64") {
    if (mode === "encode") {
      let bin = "";
      for (const b of enc.encode(input)) bin += String.fromCharCode(b);
      return btoa(bin);
    }
    const bin = atob(input.trim());
    return dec.decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  }

  if (codec === "base64url") {
    if (mode === "encode") {
      let bin = "";
      for (const b of enc.encode(input)) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
    const norm = input.trim().replace(/-/g, "+").replace(/_/g, "/");
    const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(padded);
    return dec.decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  }

  if (codec === "hex") {
    if (mode === "encode") return bytesToHex(enc.encode(input));
    return dec.decode(hexToBytes(input));
  }

  if (codec === "url") {
    return mode === "encode" ? encodeURIComponent(input) : decodeURIComponent(input);
  }

  if (codec === "html") {
    if (mode === "encode") {
      return input
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }
    return input
      .replace(/&#39;/g, "'")
      .replace(/&quot;/g, '"')
      .replace(/&gt;/g, ">")
      .replace(/&lt;/g, "<")
      .replace(/&amp;/g, "&");
  }

  if (codec === "binary") {
    if (mode === "encode") {
      return Array.from(enc.encode(input), (b) => b.toString(2).padStart(8, "0")).join(" ");
    }
    const groups = input.trim().split(/\s+/).filter(Boolean);
    const bytes = new Uint8Array(groups.map((g) => {
      if (!/^[01]{1,8}$/.test(g)) throw new Error(`Invalid binary byte: ${g}`);
      return parseInt(g, 2);
    }));
    return dec.decode(bytes);
  }

  throw new Error(`Unsupported codec: ${codec}`);
}
