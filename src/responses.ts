/**
 * Response builders — the §5 error policy, byte-exact.
 *
 * SILENT DROP (L3): any request failing a bearer gate -> 404 with
 * Content-Length: 0, NO body, no WWW-Authenticate, no cache headers, and
 * nothing that distinguishes it from an unknown route. No error
 * differentiation, no existence oracle, no enumeration.
 */

export function silent404(): Response {
  return new Response(null, {
    status: 404,
    headers: { "Content-Length": "0" },
  });
}

/** Authenticated but malformed -> 400 {"error":"<short string>"}. */
export function err400(code: string): Response {
  return json(400, { error: code });
}

/** Authenticated capability violation (e.g. clock-class PUT) -> 403, empty. */
export function err403empty(): Response {
  return new Response(null, {
    status: 403,
    headers: { "Content-Length": "0" },
  });
}

/** Authenticated, missing resource -> 404 {"error":"not_found"} (has a body;
 *  clients MUST NOT conflate with the empty silent-drop 404). */
export function notFoundBody(): Response {
  return json(404, { error: "not_found" });
}

/** Authenticated, over rate (§16) -> 429 {"error":"rate"} + Retry-After: 1. */
export function rate429(): Response {
  return new Response(JSON.stringify({ error: "rate" }), {
    status: 429,
    headers: { "Content-Type": "application/json", "Retry-After": "1" },
  });
}

export function json(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
