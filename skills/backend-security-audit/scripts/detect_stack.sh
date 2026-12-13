#!/usr/bin/env bash
# detect_stack.sh — detects a project's backend stacks and prints the result as JSON.
# Usage: detect_stack.sh [project_dir]   (default: current directory)
# Requires: bash, find, grep. Read-only.
set -uo pipefail

ROOT="${1:-.}"
ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || { echo '{"error":"directory not found"}'; exit 1; }

# Directories ignored everywhere (dependencies, builds, data)
PRUNE=( -name node_modules -o -name .git -o -name .next -o -name dist -o -name build
        -o -name venv -o -name .venv -o -name __pycache__ -o -name pb_data -o -name coverage -o -name .claude )
# vendor/ is third-party code unless INCLUDE_VENDOR=1 (see grep_patterns.sh: first_party_vendor)
[ "${INCLUDE_VENDOR:-0}" = 1 ] || PRUNE+=( -o -name vendor )
# Extra directories to skip (e.g. EXCLUDE_DIRS=archives,old,backup)
if [ -n "${EXCLUDE_DIRS:-}" ]; then IFS=',' read -ra _extra <<< "$EXCLUDE_DIRS"; for _d in "${_extra[@]}"; do PRUNE+=( -o -name "$_d" ); done; fi

# Finds files by name (depth 4), returns relative paths. Deeper manifests are reported in "limits", never dropped silently.
MAX_DEPTH=4
find_files() { find "$ROOT" -maxdepth 4 \( "${PRUNE[@]}" \) -prune -o -type f \( "$@" \) -print 2>/dev/null | sed "s|^$ROOT/||"; }
find_dirs()  { find "$ROOT" -maxdepth 3 \( "${PRUNE[@]}" \) -prune -o -type d \( "$@" \) -print 2>/dev/null | sed "s|^$ROOT/||"; }
# True if one of the files contains the pattern
any_contains() { local pat="$1"; shift; for f in "$@"; do [ -f "$ROOT/$f" ] && grep -qiE "$pat" "$ROOT/$f" && return 0; done; return 1; }

declare -a STACKS=() INDICES=()
add() { STACKS+=("$1"); INDICES+=("\"$1\": \"$2\""); }

mapfile -t PKG   < <(find_files -name package.json)
mapfile -t COMP  < <(find_files -name composer.json)
mapfile -t PYREQ < <(find_files -name requirements.txt -o -name pyproject.toml -o -name Pipfile -o -name setup.py)

# --- Next.js
if any_contains '"next"\s*:' "${PKG[@]}" || [ -n "$(find_files -name 'next.config.*' | head -1)" ]; then
  add nextjs "package.json (next) or next.config.*"
fi

# --- Supabase
# A bare "supabase" folder (e.g. lib/supabase/) is not enough: require a Supabase project or a client dependency
SUPA_DIR="$(find_files -path '*supabase/config.toml' | head -1)"
[ -n "$SUPA_DIR" ] || SUPA_DIR="$(find_dirs -path '*supabase/migrations' | head -1)"
if [ -n "$SUPA_DIR" ] || any_contains '"@supabase/' "${PKG[@]}" || any_contains '^supabase([=<>~ \[]|$)' "${PYREQ[@]}" \
   || any_contains '"supabase/' "${COMP[@]}"; then
  add supabase "${SUPA_DIR:-supabase dependency}"
fi
# --- PostgREST (self-hosted): same exposure model as Supabase (grants, RLS, /rpc/), so the supabase checklist applies
mapfile -t PGRST_FILES < <(find_files -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose.yml' -o -name 'compose.yaml' \
  -o -name '.env*' -o -name 'Dockerfile*' -o -name '*.conf')
POSTGREST=false
if any_contains 'postgrest/postgrest|PGRST_DB_(URI|ANON_ROLE|SCHEMAS?)|^[[:space:]]*db-anon-role[[:space:]]*=' "${PGRST_FILES[@]}"; then
  POSTGREST=true
  if [[ " ${STACKS[*]} " != *" supabase "* ]]; then add supabase "PostgREST (postgrest image / PGRST_* / db-anon-role): supabase checklist"; fi
fi

# --- PocketBase
PB_DIR="$(find_dirs -name pb_migrations -o -name pb_hooks | head -1)"
if [ -n "$PB_DIR" ] || any_contains '"pocketbase"\s*:|pocketbase' "${PKG[@]}" "${PYREQ[@]}"; then
  add pocketbase "${PB_DIR:-pocketbase dependency}"
fi

# --- PHP / MySQL
# No depth limit here: large PHP projects keep scripts deep in the tree
# Bundled tools (phpMyAdmin, Adminer…) are not application code: their config must not load the PHP checklist
PHP_COUNT="$(find "$ROOT" \( "${PRUNE[@]}" -o -iname 'phpmyadmin*' -o -iname 'adminer*' -o -iname 'phppgadmin*' \) -prune \
  -o -type f -name '*.php' ! -iname 'adminer*.php' -print 2>/dev/null | wc -l | tr -d ' ')"
if [ "${#COMP[@]}" -gt 0 ] || [ "$PHP_COUNT" -gt 0 ]; then
  add php-mysql "composer.json=${#COMP[@]}, .php files=$PHP_COUNT"
fi

# --- Flask
if any_contains '(^|[^a-z])flask' "${PYREQ[@]}" \
   || grep -rqlE --include='*.py' --exclude-dir={venv,.venv,node_modules,__pycache__} '^\s*(from flask import|import flask)' "$ROOT" 2>/dev/null; then
  add flask "requirements/pyproject or import flask"
fi

# --- FastAPI
if any_contains '(^|[^a-z])fastapi' "${PYREQ[@]}" \
   || grep -rqlE --include='*.py' --exclude-dir={venv,.venv,node_modules,__pycache__} '^\s*from fastapi import' "$ROOT" 2>/dev/null; then
  add fastapi "requirements/pyproject or import fastapi"
fi

# --- Django
if [ -n "$(find_files -name manage.py | head -1)" ] || any_contains '(^|[^a-z_-])django([^a-z_-]|$)' "${PYREQ[@]}"; then
  add django "manage.py or django dependency"
fi

# --- Go
mapfile -t GOMOD < <(find_files -name go.mod)
[ "${#GOMOD[@]}" -gt 0 ] && add go "${GOMOD[0]}"

# --- Node.js backend (hors Next.js)
if any_contains '"(express|fastify|koa|hono|@nestjs/core|@hapi/hapi|restify)"\s*:' "${PKG[@]}"; then
  add node-express "package.json (express/fastify/koa/hono/nestjs)"
fi

# --- Laravel
if any_contains 'laravel/framework' "${COMP[@]}" || [ -n "$(find_files -name artisan | head -1)" ]; then
  add laravel "composer.json (laravel/framework) or artisan"
fi

# --- Firebase
FB_FILE="$(find_files -name firebase.json -o -name firestore.rules -o -name storage.rules -o -name database.rules.json -o -name .firebaserc | head -1)"
if [ -n "$FB_FILE" ] || any_contains '"(firebase|firebase-admin|firebase-functions)"\s*:|firebase[-_]admin' "${PKG[@]}" "${PYREQ[@]}"; then
  add firebase "${FB_FILE:-firebase dependency}"
fi

# --- MySQL / MariaDB (the database itself, whatever the language)
mapfile -t COMPOSE < <(find_files -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose.yml' -o -name 'compose.yaml')
mapfile -t CNF < <(find_files -name '*.cnf')
mapfile -t SQLF < <(find_files -name '*.sql' | head -50)
SQL_TOTAL="$(find_files -name '*.sql' | wc -l | tr -d ' ')"
mapfile -t ENVS < <(find_files -name '.env*')
if any_contains 'image:\s*["'"'"']?(mysql|mariadb|bitnami/mysql|bitnami/mariadb)' "${COMPOSE[@]}" \
   || [ "${#CNF[@]}" -gt 0 ] \
   || any_contains '"(mysql|mysql2|mariadb)"\s*:|pymysql|mysqlclient|mysql-connector|aiomysql' "${PKG[@]}" "${PYREQ[@]}" \
   || any_contains 'go-sql-driver/mysql' "${GOMOD[@]}" \
   || any_contains 'ENGINE\s*=\s*(InnoDB|MyISAM)|AUTO_INCREMENT' "${SQLF[@]}" \
   || any_contains '^DB_CONNECTION=mysql|mysql://|DATABASE_URL=.?mysql' "${ENVS[@]}" \
   || grep -rqlE --include='*.php' --exclude-dir={vendor,node_modules} '(mysqli_connect|new\s+mysqli|mysql:host=)' "$ROOT" 2>/dev/null; then
  add mysql "docker-compose / dependency / schema / MySQL DSN"
fi

# --- Available dependency audit tools
tools=()
for t in bun npm composer pip-audit govulncheck psql mysql rg git; do command -v "$t" >/dev/null 2>&1 && tools+=("\"$t\""); done

# --- Lockfiles (to pick the audit tool)
mapfile -t LOCKS < <(find_files -name bun.lock -o -name bun.lockb -o -name package-lock.json -o -name pnpm-lock.yaml -o -name yarn.lock -o -name composer.lock -o -name poetry.lock -o -name go.sum -o -name Pipfile.lock)

json_list() { local out="" x; for x in "$@"; do out+="${out:+, }\"$x\""; done; printf '[%s]' "$out"; }
join_by_comma() { local out="" x; for x in "$@"; do out+="${out:+, }$x"; done; printf '%s' "$out"; }

GIT=false; git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 && GIT=true
GIT_ROOT="$($GIT && git -C "$ROOT" rev-parse --show-toplevel)"

# Infrastructure hints: self-hosted PaaS / reverse proxy / CDN (each adds "to verify" items, see SKILL.md)
declare -a INFRA=()
mapfile -t COMPOSE_ALL < <(find_files -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose.yml' -o -name 'compose.yaml')
any_contains 'dokploy-network|dokploy' "${COMPOSE_ALL[@]}" && INFRA+=(dokploy)
$POSTGREST && INFRA+=(postgrest)
{ any_contains 'traefik\.|image:\s*["'"'"']?traefik' "${COMPOSE_ALL[@]}" || [ -n "$(find_files -name 'traefik.yml' -o -name 'traefik.toml' | head -1)" ]; } && INFRA+=(traefik)
if any_contains 'cloudflared|cloudflare' "${COMPOSE_ALL[@]}" || [ -n "$(find_files -name 'wrangler.toml' -o -name 'wrangler.json' -o -name 'wrangler.jsonc' | head -1)" ] \
   || grep -rqliE --include='*.ts' --include='*.js' --include='*.php' --include='*.py' --include='*.go' --exclude-dir={node_modules,vendor,.git,.next} 'cf-connecting-ip' "$ROOT" 2>/dev/null; then
  INFRA+=(cloudflare)
fi

# Limits hit, in the format shared by all scripts: <script>:<kind>:<subject>:<detail>:<how to lift it>
# (find_secrets.sh / grep_patterns.sh print the same fields on "# limit:" lines; coverage.sh collects them all)
declare -a LIMITS=()
MANIFESTS=( -name package.json -o -name composer.json -o -name requirements.txt -o -name pyproject.toml -o -name Pipfile
            -o -name setup.py -o -name go.mod -o -name manage.py -o -name artisan -o -name firebase.json -o -name '*.rules'
            -o -name 'next.config.*' -o -name 'docker-compose*.y*ml' -o -name 'compose.y*ml' -o -name config.toml )
# (no -mindepth: it would disable the pruning of node_modules & co. at shallow levels; depth = number of "/" + 1)
mapfile -t DEEP < <(find "$ROOT" \( "${PRUNE[@]}" \) -prune -o -type f \( "${MANIFESTS[@]}" \) -print 2>/dev/null | sed "s|^$ROOT/||" \
  | awk -F/ -v d="$MAX_DEPTH" 'NF > d' | sort)
mapfile -t DEEPD < <(find "$ROOT" \( "${PRUNE[@]}" \) -prune -o -type d \( -name pb_migrations -o -name pb_hooks -o -path '*supabase/migrations' \) -print 2>/dev/null \
  | sed "s|^$ROOT/||" | awk -F/ 'NF > 3' | sort)
if [ "${#DEEP[@]}" -gt 0 ] || [ "${#DEEPD[@]}" -gt 0 ]; then
  first="$(printf '%s' "${DEEP[0]:-${DEEPD[0]:-}}" | tr ':"\\' '___')"
  LIMITS+=("detect_stack:depth:manifests:$(( ${#DEEP[@]} + ${#DEEPD[@]} )) manifests or stack folders beyond the detection depth (files $MAX_DEPTH, folders 3) ignored for stack detection (first $first):rerun detect_stack.sh on that subfolder or add its stack to the stack list")
fi
[ "$SQL_TOTAL" -gt 50 ] && LIMITS+=("detect_stack:sql_cap:*.sql:only 50 of $SQL_TOTAL SQL files read for MySQL detection:add mysql to the stack list if the schema is MySQL")

# Web root: the project is served as is by a web server, so files written here (report, .claude/) may be downloadable
WEB_ROOT=false
case "$ROOT/" in */htdocs/*|*/www/*|*/public_html/*|*/html/*) WEB_ROOT=true ;; esac
if [ -f "$ROOT/index.php" ] && [ ! -d "$ROOT/public" ] && [ ! -f "$ROOT/artisan" ]; then WEB_ROOT=true; fi

cat <<EOF
{
  "root": "$ROOT",
  "git": $GIT,
  "git_root": "${GIT_ROOT}",
  "web_root": $WEB_ROOT,
  "stacks": $(json_list "${STACKS[@]}"),
  "infra": $(json_list "${INFRA[@]}"),
  "evidence": { $(join_by_comma "${INDICES[@]}") },
  "lockfiles": $(json_list "${LOCKS[@]}"),
  "available_tools": [ $(join_by_comma "${tools[@]}") ],
  "limits": $(json_list "${LIMITS[@]}")
}
EOF
exit 0
