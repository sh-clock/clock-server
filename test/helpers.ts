import { env } from "cloudflare:workers";
import {
  applyD1Migrations,
  createExecutionContext,
  waitOnExecutionContext,
} from "cloudflare:test";
import { beforeEach, expect } from "vitest";
import worker from "../src/index";
import {
  AUTH_CLOCK,
  AUTH_UI,
  TEST_ADMIN_SECRET,
  bootstrapBody,
  ctB64,
  nonceB64,
} from "./fixtures";
import { MIGRATIONS } from "./migrations";

export type Principal = "admin" | "ui" | "clock";

export const AUTH: Record<Principal, string> = {
  admin: TEST_ADMIN_SECRET,
  ui: AUTH_UI,
  clock: AUTH_CLOCK,
};

/** One request through the real Worker front door (admin gate + DO forward). */
export async function call(
  method: string,
  path: string,
  opts: {
    auth?: Principal;
    bearer?: string; // raw token override (bad-token tests)
    body?: string;
    headers?: Record<string, string>;
  } = {},
): Promise<Response> {
  const headers = new Headers(opts.headers);
  const token = opts.bearer ?? (opts.auth !== undefined ? AUTH[opts.auth] : undefined);
  if (token !== undefined) headers.set("Authorization", `Bearer ${token}`);
  const init: RequestInit = { method, headers };
  if (opts.body !== undefined) init.body = opts.body;
  const ctx = createExecutionContext();
  const res = await worker.fetch(new Request(`https://clock.example${path}`, init), env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

export function callJson(
  method: string,
  path: string,
  auth: Principal | undefined,
  body: unknown,
): Promise<Response> {
  return auth === undefined
    ? call(method, path, { body: JSON.stringify(body) })
    : call(method, path, { auth, body: JSON.stringify(body) });
}

/** Fresh bootstrap. Force so it works from any prior state. */
export async function bootstrap(): Promise<void> {
  const res = await callJson("PUT", "/bootstrap", "admin", {
    ...bootstrapBody(),
    force: true,
  });
  if (res.status !== 200) {
    throw new Error(`force bootstrap failed: ${res.status} ${await res.text()}`);
  }
}

export async function applyMigrations(): Promise<void> {
  await applyD1Migrations(env.DB, MIGRATIONS);
}

/** §5 silent drop: 404, Content-Length: 0, empty body, no auth/cache headers. */
export async function expectSilent404(res: Response): Promise<void> {
  expect(res.status).toBe(404);
  expect(res.headers.get("WWW-Authenticate")).toBeNull();
  expect(res.headers.get("Cache-Control")).toBeNull();
  expect(res.headers.get("Content-Length")).toBe("0");
  expect(await res.text()).toBe("");
}

export async function putRow(
  id: string,
  ver: number,
  ep: number,
  ctLen = 64,
): Promise<Response> {
  return callJson("PUT", `/rows/${id}`, "ui", {
    ver,
    ep,
    nonce: nonceB64(2),
    ct: ctB64(ctLen, 3),
  });
}

/** Fresh config before every test (self-contained tests, any isolation mode). */
beforeEach(bootstrap);
