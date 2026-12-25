# AGENTS.md: lib-be

`lib-be` is a generic, framework-agnostic **backend library** (TypeScript) meant to be reused across projects. It currently holds authentication and security primitives. It is consumed as a **git submodule** (its own `.git`), mounted at `library/lib-be` in the host project and imported as `library/lib-be/<path>`.

Because it is shared, a change here affects every project that uses it. Keep it generic.

## Hard rules

1. **No project-specific code.** No business logic, endpoints, routes, table names, domain types, or hard-coded URLs or origins. If something only makes sense for one project, it belongs in that project.
2. **No framework or platform coupling.** Do not import Hono, Cloudflare Workers types, Durable Objects, D1, KV or `env` bindings. Storage and I/O are injected by the caller (callbacks or parameters). The Cloudflare-specific counterpart lives in the sibling `lib-cf`. Only the standard Request/Response and Web Crypto APIs are acceptable.
3. **Runtime-portable.** Use Web Crypto (`crypto.subtle`, `crypto.getRandomValues`), `TextEncoder`, `atob`/`btoa`. Do not use Node-only APIs (`Buffer`, `node:crypto`) in library code. It must run in Workers, Node ≥ 24, Deno and browsers where sensible. (`scripts/` is the exception: it is Node tooling.)
4. **No secrets or configuration read inside the library.** Secrets, public origins and TTL overrides are passed in as arguments. Never read env vars, and never derive trust from request headers such as `Host`.
5. **Stateless and pure where possible.** Functions take inputs and return results. Anything that needs persistence takes a callback, as `passwords.ts` and `sessions.ts` do.
6. **Security code is conservative.** Return `null` or `false` on any invalid input instead of throwing. Use constant-time comparisons for secrets and signatures. Never log tokens, secrets, signatures or cookie contents.
7. **Do not break the public surface casually.** Exported names, signatures, token and cookie formats, and constant values are a contract with every consumer and with already-issued tokens. Treat changes as breaking and flag them. Do not change a token format or hashing parameter without a migration story.

## Sibling libraries

`lib-be` is always used together with `lib` (types and methods shared between front end and back end), which is in turn paired with `lib-fe` (front end). Importing shared types from `library/lib/...` (e.g. `library/lib/types/authentication`) is **intentional**, not debt. Put types and logic that both sides need in `lib`, not here. Keep the dependency one-way: `lib-be` may import `lib`, and `lib` must never import `lib-be`.

## Layout

```
constants.ts          shared names and TTLs (cookie names, token lifetimes, DPoP windows, header names)
types/user.ts         MiddlewareAuthData, ParsedRefreshToken
security/
  conversions.ts      base64url / base64 / sha256 / hmac helpers (the base layer, with no internal deps)
  passwords.ts        PBKDF2-SHA256 hashing and verification (salt + hash, base64); storage via callbacks
  tokens.ts           random tokens; refresh token format/parse: `<userId>.<sid>.<secret>`
  jwts.ts             HS256 JWT create/verify (hand-rolled, Web Crypto); verifyJWT returns null on any failure
  cookies.ts          all Set-Cookie builders/clearers and cookie parsing: the session cookie (carries the JWT) and the refresh cookie
  sessions.ts         cookie-session path: session id, HMAC sign/verify, createSession / verifySession / invalidateSession (storage via callbacks)
  dpop.ts             DPoP proof verification (RFC 9449, ES256/P-256, via `jose`)
  dpop-nonce.ts       stateless HMAC server nonces for DPoP (RFC 9449 §8)
  permissions.ts      scoped role-based authorisation (createRoleAuthorisation); roles and assignment loading are passed in
util/                 (empty; for generic helpers)
scripts/              Node CLI tooling (set-initial-password.js)
*.test.ts             unit tests, colocated beside the module
```

Dependency direction: `constants`, `types` and `conversions` are the base. The other security modules depend on them and, at most, on each other (`jwts` → `sessions`, `dpop` → `conversions`). Do not add cycles.

## Two supported auth modes

Both are supported on purpose; projects pick the one that fits their security needs.

1. **Password + cookie (low ceremony).** `passwords` checks the password, then either
   - a stateless JWT in the session cookie: `jwts.createJWT<JWTPayload>` + `cookies.createSessionCookie`, read back with `cookies.getSessionFromCookie` + `jwts.verifyJWT`; or
   - a stored session: `sessions.createSession` / `verifySession` / `invalidateSession`, where storage is injected and revocation is a delete.
2. **DPoP + refresh token (high security).** The flow described below, using `DpopJWTPayload`.

JWT types come from `library/lib/types/authentication`: `JWTPayload` is the generic claim set (`sub`, `username`, `iat`, `exp`); `DpopJWTPayload` extends it with `sid` and `cnf.jkt`. `SessionTokenInfo` is what `verifySession` returns. Do not add DPoP-only fields to the generic type.

## How the host project uses it

The host is a Cloudflare Workers + Hono service. It imports individual modules by path. There is no barrel/index file, so import only what you need, e.g. `library/lib-be/security/jwts`.

- **Login:** `passwords.verifyPassword` / `hashPassword`, `dpop.verifyDpopProof`, `dpop-nonce.verifyDpopNonce`.
- **Session response:** `jwts.createJWT` (access token, `ACCESS_TOKEN_TTL_S`), `tokens.formatRefreshToken`, `cookies.createRefreshCookie`.
- **Refresh:** `tokens.parseRefreshToken`, `dpop` + `dpop-nonce`, `cookies.clearRefreshCookie`.
- **Auth middleware:** `jwts.verifyJWT`, `dpop.getDpopToken` + `verifyDpopProof` (with the access token, so `ath` is checked), and `MiddlewareAuthData` stored under `MIDDLEWARE_AUTH_DATA_KEY`.
- **DPoP nonce middleware:** `dpop-nonce.createDpopNonce`, `DPOP_NONCE_HEADER`.
- **Authorisation:** `permissions.createRoleAuthorisation` with the host's roles, then `isAllowed` in a middleware or `can` / `canAssignRole` / `outranks` in handlers. The host loads the assignments and returns the 401/403.
- **Request tracing:** `TRACER`, `TRACER_HEADER`.
- **Durable Object session store (`lib-cf`):** `sha256`, `randomToken`, and the TTL constants (`ABSOLUTE_TTL_MS`, `IDLE_TTL_MS`, `REFRESH_GRACE_MS`, `JTI_WINDOW_MS`).

The host uses mode 2. Its model is: short-lived DPoP-bound access JWT + rotating refresh token (HttpOnly cookie scoped to the refresh path) with idle and absolute lifetimes, jti replay window, and optional server nonces. The library supplies the primitives; **the caller owns the policy** (comparing `jkt` against the bound key, checking `jti` replays, rotation, storage).

## Conventions

- TypeScript, ESM, strict mode. Named exports only; no default exports. Match the host's `tsconfig` (it typechecks this folder via path imports).
- Imports within the library are **relative** (`../constants`), never via `library/lib-be/...`.
- Constants live in `constants.ts`, kept in alphabetical order, each with a short comment giving the unit (`_MS`, `_S`) and meaning. TTL names carry their unit suffix.
- Public functions get a brief JSDoc saying what they return on failure and what the caller still has to check.
- Dependencies are kept minimal. `jose` is currently the only runtime dependency (used by `dpop.ts`). It is declared by the host project, so do not add a `package.json` dependency here without discussing it. Prefer Web Crypto over a new package.
- Tests use Vitest and sit beside the module as `<module>.test.ts`. Tests must not need network, Workers bindings or the host project. Every security function needs tests for both the valid and the invalid or tampered path; all modules under `security/` currently have a test file, keep it that way. Run them from the host (`pnpm test` in `service/`).

## Known debt (do not copy these patterns; fix when touching them)

- `passwords.ts`: the PBKDF2 iteration count (`PASSWORD_PBKDF2_ITERATIONS`, 100,000) is below current OWASP guidance but is the maximum Cloudflare Workers' Web Crypto accepts, so do not raise it for Workers hosts. Any change needs a versioned hash format (stored hashes are `base64(salt + hash)` with no version) so existing hashes keep verifying. The value is duplicated in `scripts/set-initial-password.js` (plain Node, cannot import the `.ts` constant); keep them in sync.

## Rules for agents

- **Ignore commented-out code.** Never delete, restore, "clean up" or flag it as debt. It is there for a reason the author has not written down. Leave it exactly as it is.
- **Keep this file current.** After working in this library, or in a project that uses it, update this AGENTS.md if you learned something it gets wrong or lacks: a changed layout, a new module or rule, a usage pattern, a resolved or newly found piece of debt. Keep the update small and factual, and do not add project-specific details.

## Working in this repo

- This folder is its own git repository (a submodule). Commit here first, then update the submodule pointer in the host project. Do not commit host-project changes from inside this repo.
- Before adding anything, ask: "would a different project with a different backend framework want this?" If not, put it elsewhere.
- When you change behaviour, update the tests, and update this file if the layout or rules change.
