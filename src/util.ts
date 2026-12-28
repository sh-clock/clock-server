/**
 * Encoding / validation helpers. The server is an untrusted relay (L1): it
 * never decrypts anything — these helpers only move opaque bytes between
 * wire encodings (base64/hex) and storage (BLOB), and validate the
 * clear-visible shapes the protocol lets it police (§16).
 */

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null;
}

/** Exact-size ArrayBuffer copy (SQLite BLOBs and D1 binds want ArrayBuffer). */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const ab = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(ab).set(bytes);
  return ab;
}

export function bytesToB64(bytes: Uint8Array): string {
  // Chunked: String.fromCharCode spread with 64KiB inputs would blow the
  // argument limit if done in one shot.
  let s = "";
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    s += String.fromCharCode(...bytes.subarray(i, Math.min(i + CH, bytes.length)));
  }
  return btoa(s);
}

export function b64ToBytes(s: string): Uint8Array | null {
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

const HEX32_RE = /^[0-9a-f]{32}$/; // 16 bytes (KDF salt, §2)
const HEX64_RE = /^[0-9a-f]{64}$/; // 32 bytes (AUTH_* tokens, §2)

export function isHex32(s: unknown): s is string {
  return typeof s === "string" && HEX32_RE.test(s);
}

export function isHex64(s: unknown): s is string {
  return typeof s === "string" && HEX64_RE.test(s);
}

/** u32 in [min, 4294967295]; ver's first accepted value is 1 (§2). */
export function isU32(n: unknown, min: number): n is number {
  return (
    typeof n === "number" &&
    Number.isInteger(n) &&
    n >= min &&
    n <= 4294967295
  );
}

/** Defensive coercions for SQLite row values (schema is NOT NULL; these
 *  only keep types honest if that invariant were ever broken). Accept
 *  undefined for noUncheckedIndexedAccess row accesses. */
export function asStr(v: SqlStorageValue | undefined): string {
  return typeof v === "string" ? v : String(v ?? "");
}

export function asNum(v: SqlStorageValue | undefined): number {
  return typeof v === "number" ? v : Number(v ?? 0);
}

export function asBlob(v: SqlStorageValue | undefined): ArrayBuffer {
  return v instanceof ArrayBuffer ? v : new ArrayBuffer(0);
}
