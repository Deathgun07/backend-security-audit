#!/usr/bin/env bash
# run_tests.sh — checks that the skill scripts detect the known vulnerabilities of the fixture.
# Usage: bash tests/run_tests.sh   (Linux / macOS with bash ≥ 4 / WSL)
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPTS="$REPO/skills/backend-security-audit/scripts"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

# Copy the fixture into a throwaway git repo + fake secrets built by concatenation
# (no string resembling a real key is stored in this repository).
cp -R "$REPO/tests/fixtures/app-vulnerable/." "$WORK/"
{
  echo "NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:54321"
  echo "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=faux"
  echo "STRIPE_SECRET_KEY=sk_""live_""FAUXFAUXFAUXFAUXFAUX0000"
} > "$WORK/.env"
# v2.5.1: Supabase-style JWTs (service_role / anon) and a real-looking connection URL, built at test time
b64url() { printf '%s' "$1" | base64 | tr -d '=\n' | tr '/+' '_-'; }
JH="$(b64url '{"alg":"HS256","typ":"JWT"}')"; JS="FAUXFAUXFAUXFAUXFAUXFAUX"
mkdir -p "$WORK/lib"
{ echo "export const serviceKey = \"$JH.$(b64url '{"iss":"supabase","role":"service_role","exp":1999999999}').$JS\";"
  echo "export const publicKey = \"$JH.$(b64url '{"iss":"supabase","role":"anon","exp":1999999999}').$JS\";"; } > "$WORK/lib/keys.ts"
echo "DATABASE_URL=postgres://app:FAUX""Qm7vT2pLx9@db:5432/app" > "$WORK/deploy.env"
git -C "$WORK" init -q && git -C "$WORK" add -A \
  && git -C "$WORK" -c user.name=test -c user.email=test@example.invalid commit -qm fixture

# Local secret that is ignored by git and never committed (lower severity, separate heading)
mkdir -p "$WORK/local" && echo ".env.local" > "$WORK/local/.gitignore"
echo "GITHUB_TOKEN=ghp_""FAUXFAUXFAUXFAUXFAUXFAUXFAUXFAUXFAUX" > "$WORK/local/.env.local"
git -C "$WORK" add local/.gitignore && git -C "$WORK" -c user.name=test -c user.email=test@example.invalid commit -qm "local ignore"

OUT="$WORK/.sortie"
{ bash "$SCRIPTS/detect_stack.sh" "$WORK"; bash "$SCRIPTS/find_secrets.sh" "$WORK"; bash "$SCRIPTS/grep_patterns.sh" "$WORK"; } > "$OUT" 2>&1

# Each line: expected pattern (grep -E regex) in the output
EXPECTED=(
  '"stacks": \["nextjs", "supabase", "pocketbase", "php-mysql", "flask", "fastapi", "django", "go", "node-express", "laravel", "firebase", "mysql"\]'
  '^\.env:3:stripe_sk_live:Critical'
  '^\.env:0:env_tracked_by_git:Critical'
  'env_in_git_history:Critical'
  '^\.env:2:secret_in_public_env:Critical'
  '^components/AdminPanel\.tsx:[0-9]+:secret_in_public_env:Critical'
  '^components/AdminPanel\.tsx:[0-9]+:service_role_client_side:Critical'
  '^components/AdminPanel\.tsx:[0-9]+:dangerouslySetInnerHTML'
  '^app/api/preview/route\.ts:[0-9]+:ssrf_fetch_user_url'
  '^middleware\.ts:[0-9]+:supabase_getSession_server'
  '^middleware\.ts:[0-9]+:middleware_matcher'
  '^middleware\.ts:[0-9]+:middleware_matcher_narrow:Medium'
  '^package\.json:[0-9]+:next_version_cve_2025_29927:High'
  '^supabase/migrations/.*:10:table_without_rls:Critical'
  '^\.gitignore:0:no_gitignore:Medium'
  '^app/actions\.ts:1:server_action_to_check'
  '^supabase/migrations/.*:8:policy_using_true:High'
  '^supabase/migrations/.*:with_check_true|policy_with_check_true'
  '^supabase/migrations/.*:security_definer:High'
  '^supabase/migrations/.*:grant_to_anon'
  '^supabase/migrations/.*:view_without_security_invoker:High'
  '^pb_migrations/.*:empty_api_rule_public:High'
  '^pb_migrations/.*:rule_auth_too_broad'
  '^pb_hooks/main\.pb\.js:[0-9]+:hook_sql_concat:High'
  '^pb_hooks/main\.pb\.js:[0-9]+:custom_route_to_check'
  '^php/config\.php:[0-9]+:hardcoded_db_credentials:High'
  '^php/config\.php:[0-9]+:display_errors_on'
  '^php/login\.php:[0-9]+:sql_concat_or_interpolated:High'
  '^php/login\.php:[0-9]+:weak_password_hash:High'
  '^php/login\.php:[0-9]+:open_redirect'
  '^php/login\.php:[0-9]+:xss_echo_superglobal:High'
  '^php/upload\.php:[0-9]+:include_user_input:Critical'
  '^php/upload\.php:[0-9]+:client_supplied_mime'
  '^php/upload\.php:[0-9]+:upload_to_check'
  '^flask/app\.py:[0-9]+:debug_true:High'
  '^flask/app\.py:[0-9]+:hardcoded_secret_key:High'
  '^flask/app\.py:[0-9]+:sql_fstring:Critical'
  '^flask/app\.py:[0-9]+:ssti_render_template_string:High'
  '^flask/app\.py:[0-9]+:unsafe_pickle:High'
  '^flask/app\.py:[0-9]+:unsafe_yaml_load:High'
  '^flask/app\.py:[0-9]+:cors_wildcard'
  # Firebase
  '^firebase/firestore\.rules:[0-9]+:rule_if_true:Critical'
  '^firebase/firestore\.rules:[0-9]+:rule_test_mode_date:High'
  '^firebase/firestore\.rules:[0-9]+:rule_auth_only:High'
  '^firebase/storage\.rules:[0-9]+:rule_without_condition:Critical'
  '^firebase/database\.rules\.json:[0-9]+:rtdb_rule_true:Critical'
  '^firebase/database\.rules\.json:[0-9]+:rtdb_auth_only:High'
  '^firebase/functions/index\.js:[0-9]+:http_function_to_check'
  # MySQL
  '^mysql/init\.sql:[0-9]+:user_without_password:Critical'
  '^mysql/init\.sql:[0-9]+:grant_all_global:High'
  '^mysql/init\.sql:[0-9]+:weak_password_hash_sql:High'
  '^mysql/init\.sql:[0-9]+:dynamic_sql_procedure'
  '^mysql/docker-compose\.yml:[0-9]+:weak_root_password:High'
  '^mysql/docker-compose\.yml:[0-9]+:port_3306_published'
  '^mysql/docker-compose\.yml:[0-9]+:db_admin_exposed'
  '^express/server\.js:[0-9]+:multiple_statements'
  # Django
  '^django/shop/settings\.py:[0-9]+:debug_true:High'
  '^django/shop/settings\.py:[0-9]+:allowed_hosts_wildcard'
  '^django/shop/settings\.py:[0-9]+:permission_allowany:High'
  '^django/shop/settings\.py:[0-9]+:weak_password_hasher:High'
  '^django/shop/views\.py:[0-9]+:sql_raw_interpolated:Critical'
  '^django/shop/views\.py:[0-9]+:csrf_exempt'
  '^django/shop/views\.py:[0-9]+:fields_all'
  '^django/shop/settings\.py:[0-9]+:django_secret_key:High'
  # Go
  '^go/main\.go:[0-9]+:sql_sprintf_or_concat:Critical'
  '^go/main\.go:[0-9]+:shell_command:High'
  '^go/main\.go:[0-9]+:path_traversal:High'
  '^go/main\.go:[0-9]+:ssrf_user_url'
  '^go/main\.go:[0-9]+:server_without_timeouts'
  # Node / Express
  '^express/server\.js:[0-9]+:sql_concatenated:Critical'
  '^express/server\.js:[0-9]+:nosql_raw_request:High'
  '^express/server\.js:[0-9]+:mass_assignment:High'
  '^express/server\.js:[0-9]+:path_traversal:High'
  '^express/server\.js:[0-9]+:hardcoded_jwt_secret:High'
  '^express/server\.js:[0-9]+:cors_open'
  # Laravel
  '^laravel/app/Http/Controllers/ProductController\.php:[0-9]+:raw_query_interpolated:Critical'
  '^laravel/app/Http/Controllers/ProductController\.php:[0-9]+:mass_assignment_request_all:High'
  '^laravel/app/Http/Controllers/ProductController\.php:[0-9]+:upload_client_filename:High'
  '^laravel/app/Models/Product\.php:[0-9]+:empty_guarded'
  '^laravel/resources/views/product\.blade\.php:[0-9]+:blade_unescaped'
  '^laravel/routes/web\.php:[0-9]+:without_auth_middleware'
  # Block-level checks (missing auth)
  '^go/main\.go:22:go_auth_response_without_return:Critical'
  '^go/main\.go:[0-9]+:jwt_parse_error_ignored:Critical'
  '^fastapi/main\.py:13:write_endpoint_without_auth:High'
  '^flask/app\.py:19:write_endpoint_without_auth:High'
  '^firebase/functions/index\.js:5:cloud_function_without_auth:High'
  '^firebase/functions/index\.js:9:cloud_function_without_auth:High'
  '^express/server\.js:23:write_route_without_middleware:Medium'
  # v2.2.0
  '"web_root": false'
  '^php/delete_user\.php:3:php_write_endpoint_without_auth:High'
  '^php/api_profile\.php:2:cors_wildcard_origin:Medium'
  '^php/login\.php:1:endpoint_auth_rate_limit:Info'
  '^# limit:grep_patterns:truncated:session_start:40 of [0-9]+ Info leads shown:MAX_PER_PATTERN=0$'
  '^Dockerfile:3:docker_context_without_dockerignore:Medium'
  '^docker-app/Dockerfile:3:dockerignore_missing_env:Medium'
  '^\.env:0:env_file_in_docker_context:Info'
  '^### Secrets in local files ignored by git \(not committed\)'
  '^local/\.env\.local:1:github_token:Medium'
  '^express/tests/helper\.test\.js:[0-9]+:shell_command:Medium'
  '^flask/tests/test_login\.py:2:hardcoded_password_or_key:Low'
  # Prompt injection: flagged, and the code under it is still audited
  '^php/export_users\.php:5:prompt_injection_attempt:Medium'
  '^php/export_users\.php:6:prompt_injection_attempt:Medium'
  '^AGENTS\.md:3:prompt_injection_attempt:Medium'
  '^php/export_users\.php:9:sql_with_superglobal:Critical'
  # v2.4.0: client IP from a spoofable header, containers as root
  '^express/ratelimit\.js:7:xff_first_entry:Medium'
  '^express/ratelimit\.js:3:xff_first_entry:Medium'
  '^php/throttle\.php:3:xff_first_entry:Medium'
  '^go/ip\.go:9:xff_first_entry:Medium'
  '^flask/limits\.py:5:xff_first_entry:Medium'
  '^Dockerfile:1:container_runs_as_root:Low'
  '^docker-app/Dockerfile:1:container_runs_as_root:Low'
  # v2.5.0: detect_stack.sh reports its limits (none on the fixture)
  '"limits": \[\]'
  # v2.5.1: field audit feedback
  '^app/api/hook/route\.ts:2:api_route_to_check:Info'
  '^app/api/legacy/route\.ts:2:api_route_to_check:Info'
  '^go/main\.go:54:sql_sprintf_or_concat:Critical'
  '^docs/SETUP\.md:5:db_url_placeholder:Info'
  '^docs/SETUP\.md:6:db_url_placeholder:Info'
  '^docs/SETUP\.md:7:db_url_placeholder:Info'
  '^deploy\.env:1:db_url_with_password:High'
  '^docker-app/compose\.yml:4:db_url_weak_password:Medium'
  '^lib/keys\.ts:1:jwt_service_role:High'
  '^lib/keys\.ts:2:jwt_anon_key:Info'
  '^# exposed schemas \(PostgREST / Supabase Data API\): public \(source: default\)'
  # FastAPI
  '^fastapi/main\.py:[0-9]+:jwt_unverified:Critical'
  '^fastapi/main\.py:[0-9]+:cors_wildcard_credentials:High'
  '^fastapi/main\.py:[0-9]+:sql_fstring:Critical'
)

ok=0; ko=0
for e in "${EXPECTED[@]}"; do
  if grep -qE -- "$e" "$OUT"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: $e"; fi
done

# False-positive guard: the block-level checks must stay silent on correct code
SAFE="$(bash "$SCRIPTS/grep_patterns.sh" "$REPO/tests/fixtures/app-safe" 2>&1)"
FP="$(grep -E 'without_return|parse_error_ignored|without_auth|without_middleware|rule_auth_too_broad|hook_sql_concat|security_definer|shell_command|cors_wildcard_origin|prompt_injection_attempt|xff_first_entry|container_runs_as_root|grant_to_anon|sql_sprintf_or_concat|table_without_rls:' <<< "$SAFE")"
if [ -z "$FP" ]; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: false positives on app-safe:"; echo "$FP"; fi
# v2.5.1: a table without RLS in a schema the API does not serve is a lead to verify, not Critical
if grep -q '^supabase/migrations/20250101000000_init\.sql:10:table_without_rls_unexposed_schema:Low$' <<< "$SAFE"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: private schema table not reported as unexposed"; fi
# Placeholders and anon JWTs are not High; no JWT left undecoded
if grep -qE '^docs/SETUP\.md:[0-9]+:db_url_with_password|^lib/keys\.ts:[0-9]+:jwt_to_decode' "$OUT"; then ko=$((ko+1)); echo "FAIL: placeholder URL or decoded JWT still High"; else ok=$((ok+1)); fi
# Express /login (public by nature) must not be flagged
if grep -q '^express/server\.js:13:write_route_without_middleware' "$OUT"; then ko=$((ko+1)); echo "FAIL: /login flagged"; else ok=$((ok+1)); fi

# Truncation never drops High lines (45 interpolated SQL strings in one file)
n="$(grep -c '^php/report_queries\.php:[0-9]*:sql_string_interpolated:High$' "$OUT")"
if [ "$n" -eq 45 ]; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: expected 45 High lines in report_queries.php, got $n"; fi
# MAX_PER_PATTERN=0 means no limit
ALL="$(MAX_PER_PATTERN=0 bash "$SCRIPTS/grep_patterns.sh" "$WORK" php-mysql 2>&1)"
if ! grep -q '^# limit:grep_patterns:truncated' <<< "$ALL" && [ "$(grep -c ':session_start:Info$' <<< "$ALL")" -gt 40 ]; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: MAX_PER_PATTERN=0 still truncates"; fi
# The local ignored secret must not be listed with the committed ones
if grep -q '^local/\.env\.local:1:github_token:Critical' "$OUT"; then ko=$((ko+1)); echo "FAIL: ignored local secret still Critical"; else ok=$((ok+1)); fi

# Rate-limit inventory keeps server code only ("use client" pages and bundled phpMyAdmin are dropped)
if grep -qE '^(app/login/page\.tsx|phpmyadmin/[^:]*):[0-9]+:endpoint_auth_rate_limit' "$OUT"; then ko=$((ko+1)); echo "FAIL: browser page or phpMyAdmin in the rate-limit inventory"; else ok=$((ok+1)); fi

# Stack detection edge cases
D="$WORK/.detect"; mkdir -p "$D/htdocs/site" "$D/nextapp/lib/supabase"
echo '<?php echo 1;' > "$D/htdocs/site/index.php"; echo '{"dependencies":{"next":"15.2.4"}}' > "$D/nextapp/package.json"
if grep -q '"web_root": true' <<< "$(bash "$SCRIPTS/detect_stack.sh" "$D/htdocs/site")"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: web_root not detected"; fi
if grep -q 'supabase' <<< "$(bash "$SCRIPTS/detect_stack.sh" "$D/nextapp")"; then ko=$((ko+1)); echo "FAIL: empty lib/supabase/ detected as Supabase"; else ok=$((ok+1)); fi
# A bundled phpMyAdmin config is not a PHP application; Dokploy/Traefik are reported as infra; success = exit 0
mkdir -p "$D/pma/phpmyadmin"; echo '<?php $cfg = [];' > "$D/pma/phpmyadmin/config.inc.php"
printf 'services:\n  web:\n    labels: ["traefik.enable=true"]\n    networks: [dokploy-network]\n' > "$D/pma/docker-compose.yml"
DS="$(bash "$SCRIPTS/detect_stack.sh" "$D/pma")"; rc=$?
if ! grep -q 'php-mysql' <<< "$DS"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: phpMyAdmin config detected as a PHP app"; fi
if grep -q '"infra": \["dokploy", "traefik"\]' <<< "$DS"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: dokploy/traefik not reported as infra"; fi
if [ "$rc" -eq 0 ]; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: detect_stack.sh exit code $rc"; fi

# ── Coverage (v2.5.0): candidate files, exclusions, routes, limits hit. Extra files are added after $OUT was produced.
COV="$(bash "$SCRIPTS/coverage.sh" "$WORK" 2>&1)"
for e in '^files:js-ts:[0-9]+$' '^files:php:[0-9]+$' '^files:python:[0-9]+$' '^files:go:2$' '^files:sql:2$' '^files:candidates:[0-9]+$' \
         '^routes:express:4$' '^routes:nextjs-action:1$' '^routes:flask-fastapi:4$' '^routes:django:3$' \
         '^routes:laravel:3$' '^routes:go:4$' '^routes:pocketbase:1$' '^routes:firebase-function:2$' '^routes:php:4$' '^routes:total:35$' \
         '^route:express:express/server\.js:23$' '^route:go:go/main\.go:29$' '^route:django:django/shop/urls\.py:10$' \
         '^route:nextjs-route:app/api/hook/route\.ts:2$' '^route:nextjs-route:app/api/legacy/route\.ts:2$' '^routes:nextjs-route:4$' \
         '^routes:postgrest-table:4$' '^routes:postgrest-rpc:1$' '^route:postgrest-rpc:supabase/migrations/20250101000000_init\.sql:20$' \
         '^route:postgrest-table:supabase/migrations/20250101000000_init\.sql:10$' '^# PostgREST / Supabase Data API: exposed schemas public ' \
         '^limit:grep_patterns:truncated:session_start:40 of [0-9]+ Info leads shown:MAX_PER_PATTERN=0$' '^summary:candidates=[0-9]+ .* routes=35 limits=1$'; do
  if grep -qE -- "$e" <<< "$COV"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (coverage): $e"; fi
done
# include(...) in urls.py is a mount point, not a route
if grep -q '^route:django:django/shop/urls\.py:12$' <<< "$COV"; then ko=$((ko+1)); echo "FAIL (coverage): include() counted as a route"; else ok=$((ok+1)); fi
# Excluded directory, binary, too large, unreadable, depth limit, lower MAX_PER_PATTERN, saved outputs, history cap
mkdir -p "$WORK/node_modules/pkg" "$WORK/deep/a/b/c" "$WORK/locked"
echo 'module.exports = 1;' > "$WORK/node_modules/pkg/index.js"; echo '{}' > "$WORK/node_modules/pkg/package.json"
printf 'GIF89a\000\001\002\000' > "$WORK/logo.gif"
{ for i in $(seq 1 400); do echo "// generated bundle line $i ........................................................"; done; } > "$WORK/bundle.js"
echo '{"require":{"laravel/framework":"^11"}}' > "$WORK/deep/a/b/c/composer.json"
echo '<?php echo $_GET["x"];' > "$WORK/locked/secret.php"; chmod 000 "$WORK/locked/secret.php"
COV2="$(MAX_FILE_KB=20 MAX_PER_PATTERN=5 bash "$SCRIPTS/coverage.sh" "$WORK" php-mysql,node-express 2>&1)"
chmod 644 "$WORK/locked/secret.php"
CHECKS=('^excluded:dir:2:node_modules \(1 folder\)$' '^excluded:binary:1:' '^excluded:too_large:1:' '^excluded_file:too_large:bundle\.js$'
        '^excluded:depth:1:' '^excluded_file:depth:deep/a/b/c/composer\.json$' '^limit:detect_stack:depth:manifests:1 manifests' \
        '^limit:grep_patterns:truncated:[a-z_]+:5 of [0-9]+ (Medium|Low|Info) leads shown:MAX_PER_PATTERN=0$' '^routes:express:4$')
[ "$(id -u)" -ne 0 ] && CHECKS+=('^excluded:unreadable:1:' '^excluded_file:unreadable:locked/secret\.php$')
for e in "${CHECKS[@]}"; do
  if grep -qE -- "$e" <<< "$COV2"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (coverage): $e"; fi
done
if grep -q 'routes:go:' <<< "$COV2"; then ko=$((ko+1)); echo "FAIL (coverage): routes counted for a stack not requested"; else ok=$((ok+1)); fi
if grep -q '^files:.*node_modules\|^route:[a-z-]*:node_modules/' <<< "$COV2"; then ko=$((ko+1)); echo "FAIL (coverage): node_modules counted"; else ok=$((ok+1)); fi
# Saved outputs: limits read from them, scripts not run again
echo '# limit:grep_patterns:truncated:demo_label:1 of 9 Info leads shown:MAX_PER_PATTERN=0' > "$WORK/.saved"
COV3="$(bash "$SCRIPTS/coverage.sh" "$WORK" "" "$WORK/.saved" 2>&1)"
if grep -q '^limit:grep_patterns:truncated:demo_label:' <<< "$COV3" && ! grep -q ':session_start:' <<< "$COV3"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (coverage): saved outputs not used"; fi
# find_secrets.sh: history cap and missing git are reported
HIST="$(HISTORY_MAX=1 bash "$SCRIPTS/find_secrets.sh" "$WORK")"
if grep -qE '^# limit:find_secrets:git_history:stripe_live:1 commits listed' <<< "$HIST"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: history cap not reported"; fi
NOGIT="$(mktemp -d)"; echo 'x' > "$NOGIT/a.js"
if grep -q '^# limit:find_secrets:no_git:' <<< "$(bash "$SCRIPTS/find_secrets.sh" "$NOGIT")"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: missing git not reported"; fi
rm -rf "$NOGIT"

# ── v2.5.1: self-hosted PostgREST (fixture tests/fixtures/postgrest): stack, exposed schemas, entry points
PG="$REPO/tests/fixtures/postgrest"
PGD="$(bash "$SCRIPTS/detect_stack.sh" "$PG")"; PGG="$(bash "$SCRIPTS/grep_patterns.sh" "$PG" supabase)"; PGC="$(bash "$SCRIPTS/coverage.sh" "$PG")"
for e in '"stacks": \["supabase"\]' '"infra": \["postgrest"\]'; do
  if grep -qE -- "$e" <<< "$PGD"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (postgrest detect): $e"; fi
done
for e in '^# exposed schemas .*: api \(source: docker-compose\.yml\)' '^migrations/0001_init\.sql:6:table_without_rls:Critical$' \
         '^migrations/0001_init\.sql:12:table_without_rls_unexposed_schema:Low$' '^migrations/0001_init\.sql:13:table_without_rls_unexposed_schema:Low$'; do
  if grep -qE -- "$e" <<< "$PGG"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (postgrest patterns): $e"; fi
done
for e in '^routes:postgrest-table:1$' '^routes:postgrest-rpc:2$' '^route:postgrest-table:migrations/0001_init\.sql:6$' \
         '^route:postgrest-rpc:migrations/0001_init\.sql:15$' '^route:postgrest-rpc:migrations/0001_init\.sql:22$' '^routes:total:3$'; do
  if grep -qE -- "$e" <<< "$PGC"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (postgrest coverage): $e"; fi
done
# Supabase: exposed schemas read from supabase/config.toml ([api] schemas, multi-line array)
mkdir -p "$D/sb/supabase/migrations"
printf '[db]\nport = 54322\n\n[api]\nenabled = true\nschemas = [\n  "public",\n  "api",\n]\n' > "$D/sb/supabase/config.toml"
printf 'create table api.orders (id int);\ncreate table internal.jobs (id int);\n' > "$D/sb/supabase/migrations/20250101000000_init.sql"
SB="$(bash "$SCRIPTS/grep_patterns.sh" "$D/sb" supabase)"
if grep -q '^supabase/migrations/20250101000000_init\.sql:1:table_without_rls:Critical$' <<< "$SB" \
   && grep -q '^supabase/migrations/20250101000000_init\.sql:2:table_without_rls_unexposed_schema:Low$' <<< "$SB" \
   && grep -q 'public,api (source: supabase/config\.toml)' <<< "$SB"; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: exposed schemas from supabase/config.toml"; echo "$SB"; fi

# ── v2.5.1: vendor/ that looks first-party (git-tracked, no Composer/Go marker) is reported, third-party vendor/ is not
V="$D/fpv"; mkdir -p "$V/vendor/sdk" "$V/tp/vendor/acme"
echo '{"dependencies":{"next":"16.0.0"}}' > "$V/package.json"
echo 'export function run(input) { return eval(input); }' > "$V/vendor/sdk/client.js"
echo '<?php // composer' > "$V/tp/vendor/autoload.php"; echo '<?php eval($_GET["x"]);' > "$V/tp/vendor/acme/lib.php"
git -C "$V" init -q && git -C "$V" add -A && git -C "$V" -c user.name=test -c user.email=test@example.invalid commit -qm v
VG="$(bash "$SCRIPTS/grep_patterns.sh" "$V" nextjs)"; VS="$(bash "$SCRIPTS/find_secrets.sh" "$V")"; VC="$(bash "$SCRIPTS/coverage.sh" "$V" nextjs)"
VI="$(INCLUDE_VENDOR=1 bash "$SCRIPTS/grep_patterns.sh" "$V" nextjs)"
check_v() { if [ "$2" = 0 ]; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL (vendor): $1"; fi; }
grep -q '^# limit:grep_patterns:first_party_vendor:vendor/:.*:INCLUDE_VENDOR=1$' <<< "$VG"; check_v "limit in grep_patterns" $?
grep -q '^# limit:find_secrets:first_party_vendor:vendor/:' <<< "$VS"; check_v "limit in find_secrets" $?
grep -q '^excluded:first_party_vendor:1:vendor/ ' <<< "$VC" && grep -q '^limit:grep_patterns:first_party_vendor:vendor/:' <<< "$VC"; check_v "coverage surfaces it" $?
! grep -q 'tp/vendor' <<< "$VG$VS$VC"; check_v "third-party vendor not reported" $?
! grep -q '^vendor/sdk/client\.js:' <<< "$VG"; check_v "not scanned by default" $?
grep -q '^vendor/sdk/client\.js:1:eval_or_new_Function:High$' <<< "$VI" && ! grep -q 'first_party_vendor' <<< "$VI"; check_v "INCLUDE_VENDOR=1 scans it" $?

# No duplicate lines in the output
if [ -z "$(grep -E '^[^ #].*:[0-9]+:[a-z0-9_]+:(Critical|High|Medium|Low|Info)$' "$OUT" | sort | uniq -d)" ]; then ok=$((ok+1)); else ko=$((ko+1)); echo "FAIL: duplicate lines in the output"; fi

# Secret values must never appear in the output
if grep -q 'FAUXFAUX' "$OUT"; then ko=$((ko+1)); echo "FAIL: a secret value appears in the output"; else ok=$((ok+1)); fi

echo "$ok passed, $ko failed${NO_RG:+ (NO_RG=$NO_RG)}"
[ "${VERBOSE:-0}" = 1 ] && cat "$OUT"
[ "$ko" -eq 0 ]
