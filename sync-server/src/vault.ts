/** The most a vault file may weigh. It is held in memory while it is stored. */
const MAX_BYTES = 32 * 1024 * 1024;

const refuse = (status: number, message: string) => Response.json({ message }, { status });

/**
 * One user's vault file. It is sealed before it gets here, and nothing in this
 * Worker can open it.
 *
 * Every write names the copy it replaces, so that two machines saving at once
 * cannot lose one of the two: the second is told, merges, and tries again.
 */
export async function vault(request: Request, bucket: R2Bucket, userId: string): Promise<Response> {
  const key = `vaults/${userId}`;
  switch (request.method) {
    case "GET": {
      const object = await bucket.get(key, { onlyIf: request.headers });
      if (!object) return refuse(404, "No vault has been stored yet.");
      // no-transform: compressed on the way, the version would come out weak,
      // and no write could name it.
      const headers = { etag: object.httpEtag, "cache-control": "private, no-store, no-transform" };
      if (!("body" in object)) return new Response(null, { status: 304, headers });
      return new Response(object.body, {
        headers: { ...headers, "content-type": "application/octet-stream" },
      });
    }
    case "PUT": {
      const replaces = request.headers.get("if-match");
      const first = request.headers.get("if-none-match") === "*";
      if (!replaces === !first) {
        return refuse(428, "Say which copy this one replaces, with If-Match, or If-None-Match: *.");
      }
      if (Number(request.headers.get("content-length") ?? Infinity) > MAX_BYTES) {
        return refuse(413, "That is larger than a vault may be, or does not say how large it is.");
      }
      const stored = await bucket.put(key, await request.arrayBuffer(), {
        onlyIf: new Headers(replaces ? { "if-match": replaces } : { "if-none-match": "*" }),
      });
      if (!stored) return refuse(412, "Another machine stored a newer copy.");
      return new Response(null, { status: 204, headers: { etag: stored.httpEtag } });
    }
    default:
      return new Response(null, { status: 405, headers: { allow: "GET, PUT" } });
  }
}
