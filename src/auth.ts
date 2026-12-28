import { toArrayBuffer } from "./util";

/**
 * Bearer authentication (§4). Comparison is constant-time over the
 * hex-decoded 32 bytes — never plain ==. We use the double-HMAC
 * construction: HMAC-SHA256 both values under a fresh random key and
 * compare the tags. The fresh key means the tag comparison leaks nothing
 * even if it is not perfectly constant-time, and the two HMACs run
 * identically for every input shape.
 */

const HEX64_RE = /^[0-9a-f]{64}$/;

/** Decode exactly 64 lowercase hex chars into 32 bytes; null if malformed. */
export function decodeHex64(s: string): Uint8Array | null {
  if (!HEX64_RE.test(s)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

/** True iff a and b are both valid hex64 and decode to the same 32 bytes. */
export async function compareTokenHex(a: string, b: string): Promise<boolean> {
  const da = decodeHex64(a);
  const db = decodeHex64(b);
  // Burn identical work even when a side is malformed, so timing does not
  // reveal which side failed to decode.
  const ba = da ?? new Uint8Array(32);
  const bb = db ?? new Uint8Array(32);
  const key = crypto.getRandomValues(new Uint8Array(32));
  const k = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const ma = new Uint8Array(await crypto.subtle.sign("HMAC", k, toArrayBuffer(ba)));
  const mb = new Uint8Array(await crypto.subtle.sign("HMAC", k, toArrayBuffer(bb)));
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= ma[i]! ^ mb[i]!;
  return diff === 0 && da !== null && db !== null;
}

/**
 * Extract "Bearer <hex64>" from the Authorization header (§4/§5: hex fields
 * are lowercase). Anything else returns null -> silent 404 by the caller.
 */
export function bearerToken(request: Request): string | null {
  const h = request.headers.get("Authorization");
  if (h === null) return null;
  const m = /^Bearer ([0-9a-f]{64})$/.exec(h);
  return m?.[1] ?? null;
}

/**
 * §4a (v5.1 A5): the bearer may instead ride the WebSocket sub-protocol
 * "clock.v5.<hex64>". Non-"clock.v5." offers are ignored for auth; a
 * "clock.v5."-prefixed offer that is NOT valid hex64 (or contradictory
 * clock.v5. offers) is an invalid auth attempt — it must fail the upgrade
 * even when a valid Authorization header is also present.
 */
export type SubProtocolAuth =
  | { kind: "none" } // no clock.v5.* offers at all
  | { kind: "token"; token: string } // exactly one distinct valid offer
  | { kind: "invalid" }; // clock.v5.* offers present but malformed/contradictory

export function parseSubProtocol(header: string | null): SubProtocolAuth {
  if (header === null) return { kind: "none" };
  const offers = header
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.startsWith("clock.v5."));
  if (offers.length === 0) return { kind: "none" };
  if (new Set(offers).size !== 1) return { kind: "invalid" };
  const tok = offers[0]!.slice("clock.v5.".length);
  if (!/^[0-9a-f]{64}$/.test(tok)) return { kind: "invalid" };
  return { kind: "token", token: tok };
}
