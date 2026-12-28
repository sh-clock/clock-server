/**
 * Crypto-free wire fixtures. The worker never decrypts anything, so test
 * blobs are arbitrary bytes — only shapes (lengths, encodings) matter.
 *
 * TEST_ADMIN_SECRET is a TEST-ONLY stand-in for the deploy-time
 * ADMIN_SECRET secret (injected via vitest.config.ts miniflare.vars).
 * It protects nothing and is not a real secret.
 *
 * This module must stay importable from BOTH Node (vitest.config.ts) and
 * workerd (tests): no runtime-specific imports, only btoa/atob (both
 * runtimes provide them).
 */

export const TEST_ADMIN_SECRET = "11".repeat(32); // hex64
export const AUTH_UI = "22".repeat(32); // hex64
export const AUTH_CLOCK = "33".repeat(32); // hex64
export const SALT = "ab".repeat(16); // hex32 (16 bytes)

function bytesOf(len: number, seed: number): Uint8Array {
  const b = new Uint8Array(len);
  for (let i = 0; i < len; i++) b[i] = (i * 31 + seed) % 256;
  return b;
}

export function toB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, Math.min(i + 0x8000, bytes.length)));
  }
  return btoa(s);
}

/** 60B wrapped AES1 blob (12B nonce || 32B ct || 16B tag), base64. */
export function wrappedB64(seed = 1): string {
  return toB64(bytesOf(60, seed));
}

export function nonceB64(seed = 2): string {
  return toB64(bytesOf(12, seed));
}

export function ctB64(len: number, seed = 3): string {
  return toB64(bytesOf(len, seed));
}

export function bootstrapBody(): Record<string, unknown> {
  return {
    kdf: "argon2id",
    kdf_params: { m_kib: 65536, t: 3, p: 1 },
    salt: SALT,
    wrapped: wrappedB64(1),
    auth_ui: AUTH_UI,
    auth_clock: AUTH_CLOCK,
  };
}

export function rowBody(
  ver: number,
  ep: number,
  ctLen = 64,
): Record<string, unknown> {
  return { ver, ep, nonce: nonceB64(2), ct: ctB64(ctLen, 3) };
}
