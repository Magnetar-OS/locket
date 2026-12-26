# Locket sync server

A Cloudflare Worker that keeps one sealed vault file per account. It cannot
open it. [The threat model](../docs/threat-model.md#g-the-sync-server-or-whoever-gets-into-it)
says what whoever runs it can and cannot do.

The file is in R2. Accounts and sessions are in D1, managed by
[entro-auth](https://www.npmjs.com/package/entro-auth). Machines sign in with a
code you approve on `/device`.

## Deploy

```sh
pnpm install
pnpm wrangler login
pnpm wrangler r2 bucket create locket-sync
pnpm wrangler d1 create locket-sync      # put the id it prints in wrangler.jsonc
pnpm run deploy
openssl rand -base64 32 | pnpm wrangler secret put ENTRO_AUTH_SECRET
openssl rand -hex 12 | tee /dev/tty | pnpm wrangler secret put SIGNUP_CODE
```

An account can only be made with the sign-up code, so keep the one that prints.
Connect the first machine with `locket-cli sync login <address>`, make the
account on the page it names, then close sign-up:

```sh
pnpm wrangler secret delete SIGNUP_CODE
```

The account's password is not the vault's passphrase, and must not be the same.
There is no password reset: the server sends no mail. If you lose it, delete the
`user` row in D1 and make a new account. The vault is on your machines.

## What it answers

| | |
|---|---|
| `GET /v1/vault` | the file and its `ETag`; 304 with `If-None-Match`; 404 when there is none |
| `PUT /v1/vault` | needs `If-Match: <etag>`, or `If-None-Match: *` for the first; 412 when another machine wrote first; 32 MiB at most |
| `/device` | the page to sign in and approve a machine on |
| `/api/auth/*` | entro-auth |

The vault takes a bearer token only. The page's cookie does not reach it.

## Work on it

`pnpm test` runs the Worker under `wrangler dev` on storage of its own, and
`cargo test -p locket-sync -- --ignored` syncs two vaults through it. Neither
uses a Cloudflare account. After changing `src/auth.ts`, `pnpm generate` writes
the schema.
