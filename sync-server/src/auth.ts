import { timingSafeEqual } from "node:crypto";
import { cloudflare } from "@entro-auth/cloudflare";
import { entroAuth, type EntroAuthOptions } from "entro-auth";
import { APIError, createAuthMiddleware } from "entro-auth/api";
import { bearer, deviceAuthorization } from "entro-auth/plugins";

/** The one client that signs in with a device code: locket itself. */
export const CLIENT_ID = "locket";

const DAY = 60 * 60 * 24;

export interface AuthSettings {
  database: EntroAuthOptions["database"];
  baseURL: string;
  secret: string;
  /** What an account can be made with. Without one, none can. */
  signUpCode?: string | undefined;
}

export const buildAuth = ({ database, baseURL, secret, signUpCode }: AuthSettings) =>
  entroAuth({
    database,
    baseURL,
    secret,
    emailAndPassword: { enabled: true, minPasswordLength: 12 },
    // A machine that has not synced for this long signs in again.
    session: { expiresIn: 90 * DAY, updateAge: DAY },
    // A Worker remembers nothing between requests, so the counts are rows.
    rateLimit: {
      enabled: true,
      storage: "database",
      customRules: { "/get-session": false },
    },
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path !== "/sign-up/email") return;
        if (!signUpCode || !same(ctx.headers?.get("x-signup-code") ?? "", signUpCode)) {
          throw new APIError("FORBIDDEN", { message: "That sign-up code is not right." });
        }
      }),
    },
    plugins: [
      cloudflare(),
      bearer(),
      deviceAuthorization({
        verificationUri: "/device",
        expiresIn: "10m",
        validateClient: (id) => id === CLIENT_ID,
      }),
    ],
  });

export type Auth = ReturnType<typeof buildAuth>;

function same(given: string, wanted: string): boolean {
  const [a, b] = [Buffer.from(given), Buffer.from(wanted)];
  return a.length === b.length && timingSafeEqual(a, b);
}
