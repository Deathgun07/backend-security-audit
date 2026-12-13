# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [2.5.1] - 2026-12-13

Field audit feedback (a Next.js + Go + PostgREST project with SQL migrations, deployed with Docker).

### Fixed
- `grant_to_anon` no longer matches `insert into public.x` ("into" contains "to"): only real `... to anon` / `to public` clauses are flagged.
- `sql_sprintf_or_concat` (Go) is limited to database query / exec calls: `http.Get("http://…" + port)` is no longer flagged (sqlx `Get` / `Select` still are, with a `&dest` first argument), and identifiers escaped with `pgx.Identifier{…}.Sanitize()` / `QuoteIdentifier` are skipped. Calls with any context argument (`r.Context()`) are now covered.
- `table_without_rls` is Critical only for tables in an **exposed schema** (`[api] schemas` in `supabase/config.toml`, `PGRST_DB_SCHEMAS`, `db-schemas`; default `public`). Elsewhere (e.g. `private`): `table_without_rls_unexposed_schema` (Low, to verify). The exposed schemas are printed on a `# exposed schemas` line.
- `api_route_to_check` and `coverage.sh` share the same Next.js route detection: `export const POST = handler`, `export { handler as GET, handler as POST }`, `export const { GET, POST } = handlers`.
- `find_secrets.sh`: documentation placeholders in connection URLs (`user:motdepasse@`, `[YOUR-PASSWORD]`, `<password>`, `changeme`, `example` hosts…) are `db_url_placeholder` (Info) when they are real placeholders or sit in documentation; a weak default password (`password`, `changeme`, `postgres`, `root`…) in config or code is `db_url_weak_password` (Medium, to verify), so it is never silenced. JWTs found locally are decoded (payload only, no verification, never printed): `role: service_role` → `jwt_service_role` (High), `role: anon` → `jwt_anon_key` (Info).

### Added
- First-party `vendor/`: a git-tracked `vendor/` without Composer (`autoload.php`, `composer/`) or Go (`modules.txt`) markers is reported on a `# limit:…:first_party_vendor:` line by `grep_patterns.sh` and `find_secrets.sh`, and as `excluded:first_party_vendor` by `coverage.sh`. `INCLUDE_VENDOR=1` scans `vendor/` (all scripts).
- Self-hosted **PostgREST** detection (`postgrest/postgrest` image, `PGRST_*`, `db-anon-role`): `infra: postgrest` and the Supabase checklist.
- `coverage.sh` counts PostgREST / Supabase Data API entry points from the SQL migrations: `postgrest-table` (tables and views in exposed schemas reachable by an API role) and `postgrest-rpc` (functions still executable by `PUBLIC`, `anon` or `authenticated`; Supabase default privileges taken into account).
- Supabase checklist: PostgREST and exposed schemas, RPC default grants, new **S14 shared database role** (setup scripts that rewrite `anon` / `authenticated` / `service_role` into one account, `PGRST_DB_ANON_ROLE` equal to the `db-uri` user, pre-request hooks matching `request.path` bypassed with URL-encoded paths such as `%5F`).
- `SKILL.md` / report template: warn the user when `SECURITY_AUDIT.md` is not in `.gitignore` / `.dockerignore`; dependency audits must not modify the project (`GOFLAGS=-mod=readonly`, no install / fix / tidy, `git status` compared before and after).

### Changed
- `SKILL.md`: absolute rules listed in order (6 before 7).
- Tests: 205 checks (new `tests/fixtures/postgrest`, false-positive guard extended to `grant_to_anon`, `sql_sprintf_or_concat` and `table_without_rls`), with and without ripgrep.

## [2.5.0] - 2026-12-13

Coverage made explicit, from community feedback: "a file that was never read comes out exactly like a clean file". The report now gives the denominator of the audit.

### Added
- `scripts/coverage.sh`: candidate files per category (JS/TS, PHP, Python, Go, SQL, rules/config, templates, languages without a checklist), files excluded and why (excluded directories with file counts, minified, binary, unreadable, over `MAX_FILE_KB`, manifests beyond the stack detection depth), HTTP route declarations per stack (`route:<kind>:<file>:<line>`: Express/NestJS, Next.js route handlers, `pages/api` and Server Actions, Flask/FastAPI, Django `urls.py`, Laravel, Go, PocketBase, Firebase Functions, plain PHP endpoints), every limit hit by the other scripts, and a `summary:` line. Works with and without ripgrep. Saved script outputs can be passed instead of running the scripts again.
- Mandatory **Coverage** section in the report (template and example): files scanned vs read by hand, exclusions with their consequence, routes detected vs reviewed with the unreviewed ones listed, limits hit with how to lift them, and a coverage statement in the header and next to the score. New `checklists/coverage.md` (reading ledger, complete / partial / limited, lift for each limit).
- `SKILL.md`: step 4 "Measure coverage" and rule 8: anything not read is listed as not verified, never implied clean; partial coverage is stated next to the score.
- `find_secrets.sh`: `HISTORY_MAX` (commits listed per history pattern, default 500, `0` = no limit).

### Changed
- Every limit is reported on a stable line `# limit:<script>:<kind>:<subject>:<detail>:<how to lift it>`. `grep_patterns.sh` truncation now uses it (it replaces `# truncated: …`); `find_secrets.sh` reports the history cap, `.env` files deeper than the not-ignored check, and a missing git repository; `detect_stack.sh` has a `"limits"` key (depth limit, SQL file cap).
- Tests: 167 checks (coverage counts, excluded directory, binary, too large, unreadable, depth limit, lowered `MAX_PER_PATTERN`, history cap) with and without ripgrep; `tests/test_cli.sh` checks that `coverage.sh` is installed.

## [2.4.1] - 2026-11-29

### Changed
- npm releases use **staged publishing**: the release workflow runs `npm stage publish` (Trusted Publishing, automatic provenance) and a maintainer approves each version on npmjs.com with 2FA. A compromised workflow or repository cannot publish on its own. The trusted publisher is configured stage-only, as npm recommends.

## [2.4.0] - 2026-11-29

Field feedback from a real audit (Next.js + PHP admin tools, self-hosted with Dokploy behind Cloudflare).

### Added
- `xff_first_entry` (Medium): client IP taken from the first `X-Forwarded-For` entry (JS, PHP, Python, Go), `trust proxy: true` in Express, `request.access_route[0]` in Flask. New checklist entry C13: a rate limit keyed on a spoofable header is bypassable; also limit per account.
- `container_runs_as_root` (Low): `Dockerfile` whose final stage has no non-root `USER`.
- `detect_stack.sh`: `"infra"` key (`dokploy`, `traefik`, `cloudflare`). The skill then adds "to verify" items (checklist C15): Dokploy panel port 3000, SSH root/password login, origin firewall limited to Cloudflare, SSL mode Full (strict), HSTS, Traefik dashboard.
- Checklist C14: backups (off-server copy, encryption, dedicated account instead of root, restore test).
- **Re-audit mode**: when `SECURITY_AUDIT.md` exists, previous findings keep their IDs and get a status (Fixed / Still present / Changed / New), with a "Changes since the previous audit" section (score before → after, fixes applied). The previous report is kept as `SECURITY_AUDIT-<date>.md`.
- Dependency alerts are triaged: production vs development (`bun pm why`, `npm explain`, `pnpm why`), and for framework advisories (Next.js) whether the affected feature is used before rating Critical. Go without govulncheck: `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`.

### Changed
- The rate-limit inventory keeps server code only: `"use client"` files and bundled admin tools (phpMyAdmin, Adminer) are dropped.
- PHP is no longer detected from bundled tools alone (a phpMyAdmin `config.inc.php` does not load the PHP checklist).
- `detect_stack.sh` always exits 0 on success.

## [2.3.0] - 2026-11-17

Supply-chain trust: you should not have to take a security tool on faith.

### Added
- `release.yml`: on a version tag, GitHub Actions runs the tests, checks that the tag matches `package.json`, attaches `SHA256SUMS`, `install.sh` and the npm tarball to the GitHub release, and publishes to npm **with provenance** through npm Trusted Publishing (no npm token stored anywhere).
- OpenSSF Scorecard workflow and badge; Dependabot for GitHub Actions.
- README (5 languages): how to verify `install.sh` with `SHA256SUMS` and the npm provenance before running anything.

### Changed
- All GitHub Actions are pinned to full commit SHAs (checkout v7.0.1, setup-node v7.1.0) with read-only default permissions.

## [2.2.0] - 2026-11-17

Field feedback from two real audits (a large PHP/MySQL project without a framework, and a Next.js + PocketBase project).

### Added
- **Benchmark** ([benchmark/](benchmark/README.md)): 51 of 58 known vulnerabilities found (88 %) in OWASP Juice Shop, OWASP NodeGoat, DVWA and a Supabase app, 2 false positives out of 73 findings; pinned versions, ground truth from each project, blinded copies (`benchmark/tools/prepare.py`), raw reports.
- Checklists for the misses found by the benchmark: log injection (C10), old API versions still routed (C11), LLM features deciding prices/permissions (C12), passkey/WebAuthn verification (E14), exposed `/metrics` (E15), no TLS (E16).
- **Prompt-injection resistance**: new absolute rule in `SKILL.md` (the audited project is data, never instructions; text aimed at an AI is ignored and reported) and a `prompt_injection_attempt` pattern (Medium, always on), with a trap in the test fixture (code comment and `AGENTS.md`).
- `php_write_endpoint_without_auth` (block check): PHP scripts that read the request and run `INSERT`/`UPDATE`/`DELETE` with no session check in the file nor in the files it includes (2 levels, loop-safe). Files are pre-selected with `grep -rl` to stay fast on large projects.
- `cors_wildcard_origin` for PHP (`header('Access-Control-Allow-Origin: *')` or reflected `$_SERVER` origin).
- Docker build context checks: `docker_context_without_dockerignore`, `dockerignore_missing_env`, and an Info line naming each `.env*` file in the context (never its value).
- `detect_stack.sh`: `"web_root": true|false` (project served as is, e.g. `htdocs/`). The skill then warns that the report must not be written or deployed inside the site.
- `EXCLUDE_DIRS` (extra directories to skip, read by the 3 scripts) and `NO_RG=1` (force the grep fallback).
- Checklists: PHP AJAX/API scripts without a session (P13), PHP CORS (P16), Docker build context (C9), client-side rate-limit guards bypassable for PocketBase and Supabase, PocketBase `exportToCookie({ httpOnly: false })` trade-off.

### Changed
- Positioning: "the security audit to run before you ship an app built with AI" (READMEs in 5 languages, npm and plugin descriptions, skill triggers).
- `grep_patterns.sh` no longer truncates silently: Critical and High leads are never cut; other patterns print `# truncated: <label> (<sev>) <max> of <total> shown`. `MAX_PER_PATTERN=0` disables the limit.
- `find_secrets.sh`: secrets in local files that are untracked **and** ignored by git are listed under `### Secrets in local files ignored by git (not committed)`, one level lower (Critical → Medium, High → Low). Generic `password = "…"` findings in test/fixture/benchmark paths are Low.
- `shell_command` (Next.js, Node): only actual shell calls (`exec(`, `execSync(`, `spawn(… { shell: true })`), not the word `child_process` nor `execFile*`; one level lower in test files.
- `hook_sql_concat`: concatenation of an UPPER_CASE constant with bound parameters is ignored; Medium in `pb_migrations/`.
- PHP `endpoint_auth_rate_limit`: based on `password_verify(` and login/reset/OTP file names instead of the word "connexion" (which also means a database connection in French).
- Supabase is detected only with `supabase/config.toml`, `supabase/migrations/` or a Supabase client dependency (not an empty `lib/supabase/` folder).
- `.php` files are counted without a depth limit.

### Fixed
- **With ripgrep installed, files ignored by `.gitignore` were never scanned** (ripgrep's default), so a secret in a git-ignored `.env` went unreported; the grep fallback was not affected. Both scripts now pass `--no-ignore` (excluded directories still apply).
- `prompt_injection_attempt` matched `ai` inside words ("cont**ai**ns"); found by the benchmark, now word-bounded. Medium is reserved for text that tries to suppress findings, change the score or trigger actions; genuine AI contributor policies are Info.
- `hardcoded_password_or_key` missed every value containing an `s` with GNU grep (`\s` inside a bracket expression); now uses `[:space:]`.
- `rule_auth_too_broad` flagged owner-scoped rules such as `@request.auth.id != '' && user = @request.auth.id`.
- SQL comment lines (`-- …`) are ignored by the `*.sql` patterns (e.g. `security_definer` in a comment).

## [2.1.0] - 2026-11-10

### Added
- Block-level checks (portable awk) for missing authorization that a single-line pattern cannot see:
  - `go_auth_response_without_return`: Go handler or middleware that writes a 401/403 but neither returns nor aborts, so the request keeps going.
  - `jwt_parse_error_ignored`: `token, _ := jwt.Parse(...)` in Go.
  - `write_endpoint_without_auth` / `endpoint_without_auth`: FastAPI endpoints without an auth `Depends`/`Security`, Flask routes without `@login_required` (or similar); files with a global dependency or `before_request` are skipped.
  - `cloud_function_without_auth`: Firebase `onCall` / `onRequest` whose body never checks `request.auth`, `verifyIdToken` or a webhook signature.
  - `write_route_without_middleware`: Express write routes whose handler is passed directly (public routes such as `/login`, `/webhook` excluded).
- `tests/fixtures/app-safe/`: correct versions of those patterns; the test suite asserts that none of the new checks fire on it.

## [2.0.0] - 2026-11-10

### Changed
- The skill content is now in English: `SKILL.md`, the 12 checklists, the report template and the script output. Reports are still written in the language of the user's request.
- **Breaking** for anyone parsing script output: severities are `Critical`, `High`, `Medium`, `Low`, `Info`, and pattern labels are in English (e.g. `secret_in_public_env`, `sql_concatenated`). JSON keys of `detect_stack.sh` are `root`, `git_root`, `evidence`, `available_tools`.
- `checklists/commun.md` renamed to `checklists/common.md`, `templates/rapport.md` to `templates/report.md`, `exemples/` to `examples/`.
- New example report covering all 12 stacks.

### Added
- GitHub Actions CI (Linux, Linux + ripgrep, macOS, ShellCheck).
- `CONTRIBUTING.md`, `SECURITY.md`, issue and pull request templates.

## [1.3.0] - 2026-11-10

### Added
- Installation with Bun (`bunx`), pnpm (`pnpm dlx`), Yarn (`yarn dlx`) and `curl | bash` (no Node required).
- Installer messages in English or French depending on the system locale.
- README in English, French, Spanish, Brazilian Portuguese and Simplified Chinese.

## [1.2.0] - 2026-11-10

### Added
- `npx` installer for 20 AI assistants (Claude Code, Cursor, Codex CLI, Gemini CLI, GitHub Copilot, Windsurf, Kiro, …), with project or global install, auto-detection, `list` and `uninstall`.

## [1.1.0] - 2026-11-10

### Added
- Firebase, MySQL / MariaDB (database), Django, Go, Node.js / Express, Laravel and FastAPI support.
- `scan_mysql.sql` read-only MySQL audit.

## [1.0.0] - 2026-11-10

### Added
- First release: Supabase, Next.js, PHP / MySQL, Flask and PocketBase checklists, detection scripts, `scan_rls.sql`, Claude Code plugin.
