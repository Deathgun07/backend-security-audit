# Common checklist (always loaded)

Each item: what to look for → how to prove it → fix. Default severities, to be adjusted according to actual exposure.

## C1. Committed `.env` files — Critical (A02/A05)
- **Look for**: `find_secrets.sh` output, sections "`.env` tracked by git" and "`.env` not ignored".
- **Evidence**: `git ls-files | grep .env` + (masked) contents of a sensitive line.
- **Fix**:
```diff
# .gitignore
+.env
+.env.*
+!.env.example
```
then `git rm --cached .env` **and rotate all keys**: removing the file does not invalidate them.

## C2. Secrets in git history — Critical (A02)
- **Look for**: "Git history" section of `find_secrets.sh`. Verify with `git show <commit> --stat` then `git show <commit> -- <file> | grep -n <pattern>`.
- **Status**: "confirmed" only if the value is a real key (not a placeholder such as `xxx`, `your-key`, `changeme`).
- **Fix**: rotate the key (mandatory), then optionally `git filter-repo --path .env --invert-paths` (rewrites history, for the owner to decide).

## C3. Hardcoded secrets in code — High to Critical (A02/A07)
```ts
// ❌ vulnerable
const stripe = new Stripe("sk_live_51H...");
// ✅ fixed
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
```
- Frequent false positives: Supabase `anon` key and Firebase web config `apiKey` (public by design → Info), test keys, test fixtures, example values in README.
- If a JWT is found: decode the payload (`echo <part2> | base64 -d`) to read `role`: `anon` = Info, `service_role` = Critical.

## C4. Vulnerable dependencies — variable (A06)
Run the appropriate tool if available (reads the lockfile, no modification):
| Stack | Command |
|---|---|
| Bun | `bun audit` |
| npm | `npm audit --omit=dev` |
| pnpm | `pnpm audit --prod` |
| PHP | `composer audit` |
| Python | `pip-audit -r requirements.txt` |
- Report only **High/Critical** vulnerabilities reachable in production, grouped into a single entry per package.
- If the tool is missing: a "to verify manually" line with the command to run.

- **Production vs development**: confirm with `bun pm why <pkg>` / `npm explain <pkg>` / `pnpm why <pkg>` that a vulnerable package ships to production; dev/build tools (bundlers, linters, test runners) are Low at most.
- **Feature actually used**: a framework advisory only matters if the affected feature is used (for Next.js: `next/image` optimizer, `"use cache"`, Server Actions, middleware, i18n, rewrites to external hosts). Say which feature was checked.

## C5. No rate limiting on authentication — Medium to High (A07)
Affected endpoints: login, sign-up, OTP / SMS code, password reset, magic link, email verification.
- **Look for**: `endpoint_auth_rate_limit` output of `grep_patterns.sh`, then read the handler and the middleware.
- **Evidence of absence**: no call to a limiter (`@upstash/ratelimit`, `express-rate-limit`, `flask-limiter`, Redis counter/table, `throttle`) in the handler or upstream (middleware, reverse proxy configured in the repo: nginx `limit_req`, Caddy, Cloudflare).
- Supabase Auth / PocketBase have native limits: check the config (`supabase/config.toml` `[auth.rate_limit]`, PocketBase ≥ 0.23 Settings → Rate limits) before concluding. If not visible in the repo → "to verify".
```ts
// ✅ Next.js + Upstash
const { success } = await ratelimit.limit(`login:${ip}`);
if (!success) return new Response("Too many attempts", { status: 429 });
```
- A 4-6 digit OTP without a limit = High (enumerable).

## C6. Error messages and logs — Low to Medium (A09)
- Stack traces returned to the client, raw DB `error.message` in the HTTP response.
- Logs containing passwords, tokens, `Authorization` headers.
```ts
// ❌
return Response.json({ error: e.message }, { status: 500 });
// ✅
console.error(e); return Response.json({ error: "Internal error" }, { status: 500 });
```

## C7. Generic access control (IDOR) — High (A01)
Any route that receives an identifier (`id`, `userId`, `orderId`) from the client must verify that the resource belongs to the authenticated user **server-side** (or via RLS). The UI not showing the button is not a protection.

## C8. File upload — Medium to Critical (A04)
Check: extension allowlist **and** content check (magic bytes), max size, regenerated file name, storage outside the webroot or without execution, `Content-Disposition: attachment` for risky types (SVG/HTML = stored XSS).

## C9. Docker / deployment configuration — Medium (A05)
- DB ports publicly exposed in `docker-compose.yml` (`"5432:5432"`, `"3306:3306"`, `"8090:8090"` without a proxy) → prefer `127.0.0.1:5432:5432`.
- Default passwords (`POSTGRES_PASSWORD: postgres`, `root/root`).
- Container run as root without need (`container_runs_as_root`: no `USER` in the final stage of the `Dockerfile`, e.g. a backup or cron container).
- **Build context ships local secrets** (`docker_context_without_dockerignore`, `dockerignore_missing_env`): a `Dockerfile` with `COPY . .` / `ADD . .` and no `.dockerignore` (or one that does not exclude `.env`) sends `.env*`, `.git` and `node_modules` into the build context and into the layers of the stage that copies them. A multi-stage build that only copies the build output into the final image limits the risk, but the builder layers and the build cache still contain the secrets.
```dockerfile
# .dockerignore
.env
.env.*
!.env.example
.git
node_modules
```

## C10. Log injection — Low to Medium (A09)
User input written to logs without neutralizing line breaks lets an attacker forge log entries (or inject into log viewers).
```js
// ❌
console.log("Error: login failed for user: ", req.body.userName);
// ✅
console.log("login failed for user: %s", JSON.stringify(String(req.body.userName)));
```

## C11. Old API versions still reachable — Medium to High (A01/A09)
`/api/v1/...` kept routed after `/v2` added the missing checks: the old version still leaks data or skips authorization. Look for several version prefixes in routers / folders (`v1/`, `v2/`, `legacy/`) and compare their checks; unused versions should be removed or put behind the same guards.

## C12. LLM features — Medium to High (A04)
Chatbots, assistants and "AI actions" are untrusted input: the model can be steered by the user (prompt injection).
- Never let a model decide a price, discount, role, quantity or permission without a **server-side** bound and authorization check.
- Tool/function calls must run with the **user's** rights, not a service account, and validate every argument.
```ts
// ❌ discount chosen by the model
const coupon = generateCoupon(toolArgs.discount)
// ✅ server-side bound, independent of the model
const coupon = generateCoupon(Math.min(toolArgs.discount, MAX_DISCOUNT_FOR(user)))
```

## C13. Rate limit keyed on a spoofable header — High (A07)
`xff_first_entry`: the first `X-Forwarded-For` entry (and `trust proxy: true` in Express, `request.access_route[0]` in Flask) is written by the client. A login/OTP limit keyed on it is bypassed by sending a new value on every request; IP allow-lists and audit logs are fooled too.
```js
// ❌
const ip = req.headers["x-forwarded-for"].split(",")[0];
app.set("trust proxy", true);
// ✅ trust exactly your proxies (one hop here), or use the header your platform sets (cf-connecting-ip behind Cloudflare only)
app.set("trust proxy", 1);
const ip = req.ip;
```
- Limit **per account** as well as per IP (failed attempts on one email from many IPs).
- Only trust `CF-Connecting-IP` / `X-Real-IP` if the origin accepts traffic from that proxy only (see C15).

## C14. Backups — Medium (A05)
Look in `docker-compose*.yml`, cron files and scripts (`pg_dump`, `mysqldump`, `mongodump`, `restic`, `borg`, volume backups):
- **Off-server copy**: a backup on the same disk/VPS is lost with it.
- **Encrypted** at rest and in transit (`restic`/`borg` encryption, `gpg`, S3 SSE), credentials not in the repository.
- **Dedicated account** with read-only rights (e.g. MySQL `SELECT, LOCK TABLES, SHOW VIEW, EVENT, TRIGGER`), not `root`.
- **Restore tested** (documented procedure, last test date). No backup found in the repository → "to verify".

## C15. Self-hosted PaaS, reverse proxy and CDN — "to verify" items
When `detect_stack.sh` reports `infra`, add these checks (each is "to verify" unless the repository proves it):
| Infra | Check |
|---|---|
| Dokploy (`dokploy-network`) | panel port **3000** not exposed publicly (firewall / bind to localhost / behind auth), Dokploy admin with strong password + 2FA, Dokploy kept up to date |
| Any VPS | SSH: `PermitRootLogin no`, keys only (`PasswordAuthentication no`), fail2ban or equivalent; unattended security updates |
| Traefik | dashboard / API (`--api.insecure`, port 8080) not public; HTTP → HTTPS redirect; security headers middleware |
| Cloudflare | origin firewall accepts 80/443 **only from Cloudflare IP ranges** (otherwise the CDN/WAF is bypassed and `CF-Connecting-IP` can be forged); SSL/TLS mode **Full (strict)**, not Flexible; HSTS enabled |
| Database containers | no published ports (`3306`, `5432`, `27017`) on `0.0.0.0` |

## OWASP Top 10 (2021) mapping to use in the report
A01 Access control · A02 Crypto/secrets failures · A03 Injection (SQL, XSS, SSTI, command) · A04 Insecure design · A05 Misconfiguration · A06 Vulnerable components · A07 Authentication · A08 Integrity (deserialization) · A09 Logging · A10 SSRF
