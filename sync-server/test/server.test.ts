import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { decide, signUp, start } from "./server.ts";

let server: Awaited<ReturnType<typeof start>>;
before(async () => { server = await start(); });
after(() => server?.stop());

const post = (path: string, body: object) =>
  fetch(`${server.url}/api/auth${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

const askForCode = async () =>
  (await (await post("/device/code", { client_id: "locket" })).json()) as { device_code: string; user_code: string };

const redeem = (device_code: string) =>
  post("/device/token", { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code, client_id: "locket" });

/** A machine connected to a new account. */
async function connect(email: string) {
  const { cookie } = await signUp(server.url, email);
  const { device_code, user_code } = await askForCode();
  assert.equal(await decide(server.url, cookie, user_code, "approve"), 200);
  const { access_token } = (await (await redeem(device_code)).json()) as { access_token: string };
  const vault = (init: RequestInit = {}) =>
    fetch(`${server.url}/v1/vault`, {
      ...init,
      headers: { authorization: `Bearer ${access_token}`, ...(init.headers as Record<string, string>) },
    });
  return { cookie, vault, token: access_token };
}

test("an account takes the sign-up code", async () => {
  assert.equal((await signUp(server.url, "no@example.com", "wrong")).status, 403);
  assert.equal((await signUp(server.url, "no@example.com", "")).status, 403);
  assert.equal((await signUp(server.url, "yes@example.com")).status, 200);
});

test("a machine gets a token once its code is approved, and not before", async () => {
  const { device_code, user_code } = await askForCode();
  assert.equal((await redeem(device_code)).status, 400);
  const { cookie } = await signUp(server.url, "deny@example.com");
  assert.equal(await decide(server.url, cookie, user_code, "deny"), 200);
  assert.equal((await redeem(device_code)).status, 400);
  assert.equal((await post("/device/code", { client_id: "something-else" })).status, 400);
});

test("a write says what it replaces, and the second of two is told", async () => {
  const { vault } = await connect("write@example.com");
  assert.equal((await vault()).status, 404);
  assert.equal((await vault({ method: "PUT", body: "one" })).status, 428);
  const first = await vault({ method: "PUT", body: "one", headers: { "if-none-match": "*" } });
  assert.equal(first.status, 204);
  assert.equal((await vault({ method: "PUT", body: "two", headers: { "if-none-match": "*" } })).status, 412);

  const etag = first.headers.get("etag")!;
  const read = await vault();
  assert.equal(await read.text(), "one");
  assert.equal(read.headers.get("etag"), etag);
  assert.equal((await vault({ headers: { "if-none-match": etag } })).status, 304);

  const second = await vault({ method: "PUT", body: "two", headers: { "if-match": etag } });
  assert.equal(second.status, 204);
  assert.equal((await vault({ method: "PUT", body: "three", headers: { "if-match": etag } })).status, 412);
  assert.equal(await (await vault()).text(), "two");
  assert.equal((await vault({ method: "DELETE" })).status, 405);
});

test("a vault is its owner's, by token and not by cookie", async () => {
  const a = await connect("a@example.com");
  const b = await connect("b@example.com");
  await a.vault({ method: "PUT", body: "a's", headers: { "if-none-match": "*" } });
  assert.equal((await b.vault()).status, 404);
  assert.equal((await fetch(`${server.url}/v1/vault`)).status, 401);
  assert.equal((await fetch(`${server.url}/v1/vault`, { headers: { cookie: a.cookie } })).status, 401);
  assert.equal((await fetch(`${server.url}/v1/vault`, { headers: { authorization: "Bearer made-up" } })).status, 401);

  await fetch(`${server.url}/api/auth/sign-out`, {
    method: "POST", headers: { authorization: `Bearer ${a.token}`, "content-type": "application/json" }, body: "{}",
  });
  assert.equal((await a.vault()).status, 401);
});

test("the page cannot be framed and runs only its own script", async () => {
  const page = await fetch(`${server.url}/device`);
  const policy = page.headers.get("content-security-policy")!;
  assert.match(policy, /frame-ancestors 'none'/);
  const nonce = /script-src 'nonce-([^']+)'/.exec(policy)?.[1];
  assert.ok(nonce && (await page.text()).includes(`<script type="module" nonce="${nonce}">`));
});
