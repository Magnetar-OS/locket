import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const SIGNUP_CODE = "a-code-for-the-tests";

const root = join(import.meta.dirname, "..");
const wrangler = join(root, "node_modules/.bin/wrangler");

/** The Worker as `wrangler dev` runs it, on storage of its own. */
export async function start(port = 0) {
  const storage = mkdtempSync(join(tmpdir(), "locket-sync-"));
  const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" };
  execFileSync(
    wrangler,
    ["d1", "migrations", "apply", "DB", "--local", "--persist-to", storage],
    { cwd: root, env, stdio: "pipe" },
  );
  const child = spawn(
    wrangler,
    [
      "dev", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", storage,
      "--var", "ENTRO_AUTH_SECRET:only-for-the-tests-0123456789abcdef", "--var", `SIGNUP_CODE:${SIGNUP_CODE}`,
    ],
    { cwd: root, env, detached: true },
  );
  let said = "";
  const url = await new Promise<string>((resolve, reject) => {
    const hear = (chunk: Buffer) => {
      said += chunk;
      const ready = /Ready on (http:\/\/\S+)/.exec(said);
      if (ready?.[1]) resolve(ready[1]);
    };
    child.stdout.on("data", hear);
    child.stderr.on("data", hear);
    child.on("exit", () => reject(new Error(said)));
    setTimeout(() => reject(new Error(`not up in time:\n${said}`)), 45_000).unref();
  });
  const stop = () => {
    // The group: wrangler starts workerd under it.
    if (child.pid) process.kill(-child.pid, "SIGTERM");
    rmSync(storage, { recursive: true, force: true });
  };
  return { url, stop, log: () => said };
}

/** An address of its own for each, or the limit on sign-ups stops the tests. */
let visitors = 0;

/** What the page does: make an account, and return its cookie. */
export async function signUp(url: string, email: string, code = SIGNUP_CODE) {
  const answer = await fetch(`${url}/api/auth/sign-up/email`, {
    method: "POST",
    headers: {
      "content-type": "application/json", origin: url,
      "x-signup-code": code, "cf-connecting-ip": `192.0.2.${++visitors}`,
    },
    body: JSON.stringify({ email, name: email, password: "correct horse battery" }),
  });
  return { status: answer.status, cookie: answer.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ") };
}

/** What the page does with a code somebody typed in. */
export async function decide(url: string, cookie: string, userCode: string, decision: "approve" | "deny") {
  const headers = { cookie, origin: url, "content-type": "application/json" };
  await fetch(`${url}/api/auth/device?user_code=${userCode}`, { headers });
  const answer = await fetch(`${url}/api/auth/device/${decision}`, {
    method: "POST",
    headers,
    body: JSON.stringify({ userCode }),
  });
  return answer.status;
}
