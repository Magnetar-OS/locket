import { type Auth, buildAuth } from "./auth.ts";
import { devicePage } from "./page.ts";
import { vault } from "./vault.ts";

export interface Env {
  DB: D1Database;
  VAULTS: R2Bucket;
  ENTRO_AUTH_SECRET: string;
  SIGNUP_CODE?: string;
}

/** One per address the Worker answers on; D1 keeps no connection to share. */
const built = new Map<string, Auth>();

function authFor(origin: string, env: Env): Auth {
  const known = built.get(origin);
  if (known) return known;
  if (!env.ENTRO_AUTH_SECRET) throw new Error("ENTRO_AUTH_SECRET is not set");
  const auth = buildAuth({
    database: env.DB,
    baseURL: origin,
    secret: env.ENTRO_AUTH_SECRET,
    signUpCode: env.SIGNUP_CODE,
  });
  built.set(origin, auth);
  return auth;
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/device" && request.method === "GET") return devicePage();
    const auth = authFor(url.origin, env);
    if (url.pathname.startsWith("/api/auth/")) return auth.handler(request);
    if (url.pathname === "/v1/vault") {
      // By the token alone. A browser sends its cookie along with whatever a
      // page elsewhere asks for; it does not send this.
      const authorization = request.headers.get("authorization");
      const session = authorization
        ? await auth.api.getSession({ headers: new Headers({ authorization }) })
        : null;
      if (!session) return Response.json({ message: "Sign in again." }, { status: 401 });
      return vault(request, env.VAULTS, session.user.id);
    }
    return new Response("Not found", { status: 404 });
  },
} satisfies ExportedHandler<Env>;
