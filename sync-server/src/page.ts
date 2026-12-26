/** The page a person approves a new machine on, signing in first. */
export function devicePage(): Response {
  const nonce = crypto.randomUUID();
  return new Response(html(nonce), {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": `default-src 'none'; connect-src 'self'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`,
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
    },
  });
}

const html = (nonce: string) => `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<meta name="robots" content="noindex">
<title>Locket sync</title>
<style nonce="${nonce}">
  :root { color-scheme: light dark; font: 16px/1.5 system-ui, sans-serif }
  body { max-width: 24rem; margin: 12vh auto; padding: 0 1rem }
  form { display: grid; gap: .75rem }
  label { display: grid; gap: .25rem }
  input, button { font: inherit; padding: .5rem .75rem; border-radius: .5rem; border: 1px solid GrayText }
  button { cursor: pointer }
  #code { font: 1.5rem ui-monospace, monospace; letter-spacing: .15em; text-transform: uppercase }
  #said { min-height: 1.5em }
  [hidden] { display: none !important }
</style>
<h1>Locket sync</h1>
<form id="account" hidden>
  <p>Sign in to connect a machine. This password is for the sync server; it is not your vault's passphrase, and should not be the same.</p>
  <label>Email <input name="email" type="email" autocomplete="username" required></label>
  <label>Password <input name="password" type="password" minlength="12" autocomplete="current-password" required></label>
  <label id="signup" hidden>Sign-up code <input name="code" autocomplete="off"></label>
  <button>Continue</button>
  <button type="button" id="switch">Make an account instead</button>
</form>
<form id="device" hidden>
  <p>Connect a machine only if you just started this on it yourself, and it shows this same code. Never use a code somebody sent you.</p>
  <label>Code <input id="code" name="code" autocomplete="off" required></label>
  <button value="approve">Connect this machine</button>
  <button value="deny">Refuse</button>
</form>
<p id="said" role="status"></p>
<script type="module" nonce="${nonce}">
  const $ = (id) => document.getElementById(id);
  const say = (text) => { $("said").textContent = text; };
  const call = async (path, body, headers = {}) => {
    const answer = await fetch("/api/auth" + path, body
      ? { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) }
      : {});
    const said = await answer.json().catch(() => null);
    if (!answer.ok) throw new Error(said?.error_description ?? said?.message ?? "That did not work.");
    return said;
  };
  const show = async () => {
    const signedIn = Boolean((await call("/get-session"))?.user);
    $("account").hidden = signedIn;
    $("device").hidden = !signedIn;
  };
  const tried = (work) => async (event) => {
    event.preventDefault();
    say("");
    try { await work(event); } catch (error) { say(error.message); }
  };
  $("code").value = new URLSearchParams(location.search).get("user_code") ?? "";
  $("switch").onclick = () => {
    const making = $("signup").hidden;
    $("signup").hidden = !making;
    $("switch").textContent = making ? "Sign in instead" : "Make an account instead";
  };
  $("account").onsubmit = tried(async (event) => {
    const { email, password, code } = Object.fromEntries(new FormData(event.target));
    await ($("signup").hidden
      ? call("/sign-in/email", { email, password })
      : call("/sign-up/email", { email, password, name: email }, { "x-signup-code": code }));
    await show();
  });
  $("device").onsubmit = tried(async (event) => {
    const userCode = $("code").value.trim();
    const decision = event.submitter?.value === "approve" ? "approve" : "deny";
    // Looking the code up is what ties it to this account.
    await call("/device?user_code=" + encodeURIComponent(userCode));
    await call("/device/" + decision, { userCode });
    $("device").hidden = true;
    say(decision === "approve" ? "Connected. You can go back to Locket." : "Refused.");
  });
  show().catch((error) => say(error.message));
</script>
`;
