#!/usr/bin/env bash
# coverage.sh — what the audit can see and what it cannot: candidate files, exclusions, route declarations, limits hit.
# A file that was never read must never look like a clean file: this inventory is the denominator of the audit.
# Usage: coverage.sh [project_dir] [stacks] [saved_output ...]
#   stacks        comma-separated, as for grep_patterns.sh. Default: the stacks found by detect_stack.sh.
#   saved_output  files holding the output of find_secrets.sh / grep_patterns.sh: their "# limit:" lines are
#                 collected instead of running both scripts again (same environment, same stacks).
# Output: one fact per line ("#" lines are headings).
#   files:<category>:<count>              candidate files (js-ts, php, python, go, sql, rules-config, templates,
#                                         other-lang = languages without a checklist, candidates = total)
#   excluded:<reason>:<count>[:<detail>]  dir (detail = directory name), minified, binary, unreadable, too_large, depth
#   excluded_file:<reason>:<path>         every unreadable, too_large and depth file
#   routes:<kind>:<count>                 HTTP route / handler declarations per kind, then routes:total
#   route:<kind>:<file>:<line>            every declaration: compare with the handlers actually read
#                                         (Supabase / PostgREST: postgrest-table = table or view served by the API,
#                                          postgrest-rpc = function callable via /rpc/, both read from the SQL migrations)
#   limit:<script>:<kind>:<subject>:<detail>:<how to lift it>   every limit hit by the scripts
#   summary:<key>=<value> …               one line for the report
# Environment: EXCLUDE_DIRS, INCLUDE_VENDOR, NO_RG, MAX_PER_PATTERN, HISTORY_MAX (passed to the other scripts),
#   MAX_FILE_KB (default 1024: larger candidate files are listed as too_large, too big to review by hand).
# Requires: bash ≥ 4, find, grep, awk, sort. Works with or without ripgrep. Read-only.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="${1:-.}"
ROOT="$(cd "$ROOT" 2>/dev/null && pwd)" || { echo "directory not found: ${1:-.}" >&2; exit 1; }
STACKS_ARG="${2:-}"
SAVED=("${@:3}")
MAX_FILE_KB="${MAX_FILE_KB:-1024}"
export LC_ALL=C
cd "$ROOT" || exit 1

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

EXCL_DIRS=(node_modules vendor .git .next dist build venv .venv __pycache__ pb_data coverage .claude)
if [ "${INCLUDE_VENDOR:-0}" = 1 ]; then _k=(); for d in "${EXCL_DIRS[@]}"; do [ "$d" = vendor ] || _k+=("$d"); done; EXCL_DIRS=("${_k[@]}"); fi
if [ -n "${EXCLUDE_DIRS:-}" ]; then IFS=',' read -ra _extra <<< "$EXCLUDE_DIRS"; EXCL_DIRS+=("${_extra[@]}"); fi
PRUNE=(-name "${EXCL_DIRS[0]}"); for d in "${EXCL_DIRS[@]:1}"; do PRUNE+=(-o -name "$d"); done

# first_party_vendor: git-tracked vendor/ folders without a third-party vendoring marker
# (Composer: vendor/autoload.php or vendor/composer/, Go: vendor/modules.txt). They look like first-party code.
first_party_vendor() {
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0
  find . \( -name node_modules -o -name .git \) -prune -o -type d -name vendor -print -prune 2>/dev/null | sed 's|^\./||' | sort \
    | while IFS= read -r v; do
        { [ -f "$v/autoload.php" ] || [ -d "$v/composer" ] || [ -f "$v/modules.txt" ]; } && continue
        [ -n "$(git ls-files -- "$v" 2>/dev/null | head -1)" ] && echo "$v"
      done
}

# exposed_schemas: schemas served by PostgREST / the Supabase Data API, from supabase/config.toml ([api] schemas),
# PGRST_DB_SCHEMAS / PGRST_DB_SCHEMA (compose, env, Dockerfile) or db-schemas in a PostgREST config. Default: public.
# Sets EXPOSED_SCHEMAS (space-separated, lower case) and EXPOSED_SRC.
exposed_schemas() {
  local f v line s=""
  EXPOSED_SRC=""
  while IFS= read -r f; do
    v="$(awk '/^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec) }
              sec == "[api]" && /^[[:space:]]*schemas[[:space:]]*=/ { on = 1 }
              on { print; if ($0 ~ /\]/) on = 0 }' "$f" | grep -oE '"[A-Za-z0-9_]+"' | tr -d '"' | tr '\n' ' ')"
    [ -n "$v" ] && { s+="$v "; EXPOSED_SRC+="${EXPOSED_SRC:+, }${f#./}"; }
  done < <(find . \( -name node_modules -o -name .git \) -prune -o -type f -path '*supabase/config.toml' -print 2>/dev/null | sort)
  while IFS= read -r line; do
    f="${line%%:*}"
    v="$(sed -E 's/^[^:]*:.*(PGRST_DB_SCHEMAS?|db-schemas?)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"']?//' <<< "$line" | tr ',' ' ')"
    [ -n "${v// /}" ] && { s+="$v "; EXPOSED_SRC+="${EXPOSED_SRC:+, }${f#./}"; }
  done < <(grep -rIoE --exclude-dir=node_modules --exclude-dir=.git --include='*.yml' --include='*.yaml' --include='.env*' \
             --include='*.env' --include='*.conf' --include='Dockerfile*' --include='*.toml' \
             -e '(PGRST_DB_SCHEMAS?|db-schemas?)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"']?[A-Za-z0-9_, ]+' . 2>/dev/null | sort -u)
  EXPOSED_SCHEMAS="$(tr 'A-Z' 'a-z' <<< "$s" | tr ' ' '\n' | grep -E '^[a-z0-9_]+$' | awk '!seen[$0]++' | paste -sd' ' -)"
  [ -n "$EXPOSED_SCHEMAS" ] || { EXPOSED_SCHEMAS=public; EXPOSED_SRC=default; }
}

# ── Stacks and detect_stack.sh limits
DETECT="$(bash "$HERE/detect_stack.sh" "$ROOT" 2>/dev/null)"
if [ -n "$STACKS_ARG" ]; then STACKS=",$STACKS_ARG,"
else STACKS=",$(grep '"stacks"' <<< "$DETECT" | grep -oE '"[a-z-]+"' | grep -v '"stacks"' | tr -d '"' | paste -sd, -),"; fi
has() { [[ "$STACKS" == *",$1,"* ]]; }

# ── Inventory: every regular file outside the excluded directories
find . \( "${PRUNE[@]}" \) -prune -o -type f -print 2>"$TMP/find.err" | sed 's|^\./||' | sort > "$TMP/all"

# Unreadable and empty files (test builtins: portable), then text vs binary (grep -I skips binary files, like the scripts)
: > "$TMP/unreadable"; : > "$TMP/empty"; : > "$TMP/readable"
while IFS= read -r f; do
  if [ ! -r "$f" ]; then echo "$f" >> "$TMP/unreadable"
  elif [ ! -s "$f" ]; then echo "$f" >> "$TMP/empty"
  else echo "$f" >> "$TMP/readable"; fi
done < "$TMP/all"
tr '\n' '\0' < "$TMP/readable" | xargs -0 grep -lI '' 2>/dev/null | sort > "$TMP/text"
sort "$TMP/readable" | comm -23 - "$TMP/text" > "$TMP/binary"
# Directories find could not enter (GNU: find: 'x': Permission denied, BSD: find: x: Permission denied)
sed -n 's/^find: \(.*\): Permission denied$/\1/p' "$TMP/find.err" | sed "s/^'//; s/'$//; s|^\./||" > "$TMP/unreadable_dirs"

# Candidate files by category (text files only)
awk '
  function cat(p,   b, l) {
    b = p; sub(/.*\//, "", b); l = tolower(b)
    if (l ~ /\.min\.(js|css)$/) return "minified"
    if (l ~ /\.(ts|tsx|js|jsx|mjs|cjs|vue|svelte|astro)$/) return "js-ts"
    if (l ~ /\.(php|phtml|inc)$/) return "php"
    if (l ~ /\.py$/) return "python"
    if (l ~ /\.go$/) return "go"
    if (l ~ /\.sql$/) return "sql"
    if (l ~ /\.rules$|^database\.rules\.json$|^firebase\.json$|^\.env|^dockerfile|\.dockerfile$|^(docker-)?compose.*\.ya?ml$|\.(toml|cnf|ini|conf)$|^\.htaccess$|^caddyfile$|^vercel\.json$|^package\.json$|^composer\.json$|^requirements.*\.txt$|^pipfile$|^go\.mod$/) return "rules-config"
    if (l ~ /\.(html|htm|jinja|jinja2|j2|twig|ejs|hbs)$/) return "templates"
    if (l ~ /\.(rb|java|kt|kts|scala|cs|rs|ex|exs|swift|dart|lua|pl|cpp|c)$/) return "other-lang"
    return ""
  }
  { c = cat($0); if (c != "") print c "\t" $0 }' "$TMP/text" > "$TMP/classified"
grep -v '^minified	' "$TMP/classified" | cut -f2 | sort > "$TMP/candidates"

echo "### Files (candidate source files, outside excluded directories)"
for c in js-ts php python go sql rules-config templates other-lang; do
  n="$(grep -c "^$c	" "$TMP/classified")"; [ "$n" -gt 0 ] && echo "files:$c:$n"
done
N_CAND="$(grep -c . "$TMP/candidates")"
echo "files:candidates:$N_CAND"
echo "# other files (docs, styles, data, assets): $(( $(grep -c . "$TMP/all") - N_CAND ))"

echo
echo "### Excluded or not readable"
N_EXDIR=0
while IFS= read -r d; do
  printf '%s\t%s\n' "${d##*/}" "$(find "$d" -type f 2>/dev/null | wc -l | tr -d ' ')"
done < <(find . -mindepth 1 -type d \( "${PRUNE[@]}" \) -prune -print 2>/dev/null | grep -v '^\./\.git$') \
  | awk -F'\t' '{ n[$1] += $2; d[$1]++ } END { for (k in n) print "excluded:dir:" n[k] ":" k " (" d[k] " folder" (d[k] > 1 ? "s" : "") ")" }' \
  | sort -t: -k3,3nr > "$TMP/exdirs"
cat "$TMP/exdirs"; N_EXDIR="$(awk -F: '{ s += $3 } END { print s + 0 }' "$TMP/exdirs")"
# vendor/ folders that look first-party (git-tracked, no Composer/Go vendoring marker): excluded like third-party code
if [ "${INCLUDE_VENDOR:-0}" != 1 ]; then
  first_party_vendor | while IFS= read -r v; do
    echo "excluded:first_party_vendor:$(find "$v" -type f 2>/dev/null | wc -l | tr -d ' '):$v/ is git-tracked with no Composer or Go vendoring marker (first-party code?): not scanned, rerun with INCLUDE_VENDOR=1"
  done
fi
n="$(grep -c '^minified	' "$TMP/classified")"; [ "$n" -gt 0 ] && echo "excluded:minified:$n:*.min.js / *.min.css, skipped by the patterns"
N_BIN="$(grep -c . "$TMP/binary")"; [ "$N_BIN" -gt 0 ] && echo "excluded:binary:$N_BIN:images, archives, compiled files: not scanned"
N_UNR="$(( $(grep -c . "$TMP/unreadable") + $(grep -c . "$TMP/unreadable_dirs") ))"
[ "$N_UNR" -gt 0 ] && echo "excluded:unreadable:$N_UNR:permission denied, never scanned"
sed 's/^/excluded_file:unreadable:/' "$TMP/unreadable"; sed 's/^/excluded_file:unreadable:/; s/$/\//' "$TMP/unreadable_dirs"
# Too large to review by hand (the scripts still scan them): often generated or bundled code
find . \( "${PRUNE[@]}" \) -prune -o -type f -size +"${MAX_FILE_KB}"k -print 2>/dev/null | sed 's|^\./||' | sort \
  | comm -12 - "$TMP/candidates" > "$TMP/large"
N_LARGE="$(grep -c . "$TMP/large")"
[ "$N_LARGE" -gt 0 ] && echo "excluded:too_large:$N_LARGE:over ${MAX_FILE_KB} KB, scanned by the scripts but too big to read by hand"
sed 's/^/excluded_file:too_large:/' "$TMP/large"
# Manifests deeper than detect_stack.sh looks (files 4 levels, stack folders 3): their stack may be missed
awk -F/ 'NF > 4 { b = tolower($NF); if (b ~ /^(package\.json|composer\.json|requirements\.txt|pyproject\.toml|pipfile|setup\.py|go\.mod|manage\.py|artisan|firebase\.json|config\.toml|compose\.ya?ml)$|\.rules$|^next\.config\.|^docker-compose.*\.ya?ml$/) print }' "$TMP/all" > "$TMP/deep"
N_DEEP="$(grep -c . "$TMP/deep")"
[ "$N_DEEP" -gt 0 ] && echo "excluded:depth:$N_DEEP:manifests beyond the stack detection depth, still scanned by the patterns"
sed 's/^/excluded_file:depth:/' "$TMP/deep"

# ── Routes: HTTP route / handler declarations
: > "$TMP/notes"
PGRST_AWK="$(cat <<'AWK'
# Entry points served by PostgREST / the Supabase Data API, from SQL migrations read in order.
# -v exposed="public api" -v supa=1|0 → route:postgrest-table|postgrest-rpc:<file>:<line>
# Supabase grants anon/authenticated on new tables and functions by default (supa=1); Postgres grants EXECUTE to PUBLIC.
function api_role(r) { return r !~ /^(postgres|service_role|supabase_.*|dashboard_user|pgbouncer|authenticator|pg_.*)$/ }
function norm(n,   i) { gsub(/"/, "", n); gsub(/[ \t]/, "", n); if (index(n, ".") == 0) n = "public." n; return n }
function sch(n) { return substr(n, 1, index(n, ".") - 1) }
# roles "a, b, c" → adds (op=1) or removes (op=0) them from set[key]
function apply(set, key, roles, op,   n, a, i, r) {
  n = split(roles, a, ",")
  for (i = 1; i <= n; i++) { r = a[i]; gsub(/[" \t]|with grant option|granted by.*/, "", r); if (r == "") continue
    if (op) set[key "|" r] = 1; else delete set[key "|" r] }
}
function has_api(set, key,   k, r) { for (k in set) if (index(k, key "|") == 1) { r = substr(k, length(key) + 2); if (api_role(r)) return 1 } return 0 }
function init(set, key, roles) { apply(set, key, roles, 1) }
function objlist(s, out,   n, a, i, cnt, o, d, c, cur) {
  # comma-separated objects, commas inside parentheses ignored, argument lists dropped
  cnt = 0; d = 0; cur = ""
  for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
    if (c == "(") { d++; continue } if (c == ")") { d--; continue } if (d > 0) continue
    if (c == ",") { out[++cnt] = norm(cur); cur = ""; continue } cur = cur c }
  if (cur ~ /[^ \t]/) out[++cnt] = norm(cur)
  return cnt
}
function stmt_done(   s, m, name, objs, n, i, roles, k, rest, kind, sc) {
  s = tolower(buf); gsub(/[ \t\r\n]+/, " ", s); sub(/^ /, "", s)
  if (match(s, /^create (or replace )?(unlogged )?table (if not exists )?[a-z0-9_."]+/)) {
    name = substr(s, RSTART, RLENGTH); sub(/.* /, "", name); name = norm(name)
    if (s ~ /^create (or replace )?(unlogged )?table (if not exists )?[a-z0-9_."]+ partition of /) { buf = ""; return }
    loc[name] = FILENAME ":" sl; kind_of[name] = "table"; init(T, name, deftab)
  } else if (match(s, /^create (or replace )?(materialized )?view (if not exists )?[a-z0-9_."]+/)) {
    name = substr(s, RSTART, RLENGTH); sub(/.* /, "", name); name = norm(name)
    loc[name] = FILENAME ":" sl; kind_of[name] = "table"; init(T, name, deftab)
  } else if (match(s, /^create (or replace )?function [a-z0-9_."]+ ?\(/)) {
    name = substr(s, RSTART, RLENGTH); sub(/ ?\($/, "", name); sub(/.* /, "", name); name = norm(name)
    if (s ~ / returns (event_)?trigger /) { buf = ""; return }
    if (!(name in floc)) init(F, name, deffun)
    floc[name] = FILENAME ":" sl
  } else if (match(s, /^drop (table|view|materialized view|function) (if exists )?[a-z0-9_."]+/)) {
    name = substr(s, RSTART, RLENGTH); sub(/.* /, "", name); name = norm(name); delete loc[name]; delete floc[name]
  } else if (s ~ /^alter default privileges/) {
    op = (s ~ / grant /); roles = s; if (op) sub(/.* to /, "", roles); else sub(/.* from /, "", roles); sub(/;.*/, "", roles)
    if (s ~ / on tables /) { deftab = op ? deftab "," roles : deftab_rm(deftab, roles) }
    if (s ~ / on functions /) { deffun = op ? deffun "," roles : deftab_rm(deffun, roles) }
  } else if (s ~ /^(grant|revoke) /) {
    op = (s ~ /^grant /); roles = s; if (op) sub(/.* to /, "", roles); else sub(/.* from /, "", roles); sub(/;.*/, "", roles); sub(/ (cascade|restrict)$/, "", roles)
    if (match(s, / on all (tables|functions|routines) in schema [a-z0-9_", ]+ (to|from) /)) {
      rest = substr(s, RSTART, RLENGTH); kind = (rest ~ /tables/) ? "t" : "f"
      sub(/ on all (tables|functions|routines) in schema /, "", rest); sub(/ (to|from) $/, "", rest); gsub(/[" ]/, "", rest)
      n = split(rest, objs, ",")
      for (i = 1; i <= n; i++) {
        if (kind == "t") { for (k in loc) if (sch(k) == objs[i]) apply(T, k, roles, op) }
        else { for (k in floc) if (sch(k) == objs[i]) apply(F, k, roles, op) }
      }
    } else if (match(s, / on (function|functions|routine|procedure) .* (to|from) /)) {
      rest = substr(s, RSTART, RLENGTH); sub(/ on (function|functions|routine|procedure) /, "", rest); sub(/ (to|from) [^()]*$/, "", rest)
      n = objlist(rest, objs); for (i = 1; i <= n; i++) apply(F, objs[i], roles, op)
    } else if (match(s, / on (table )?[a-z0-9_.", ]+ (to|from) /)) {
      rest = substr(s, RSTART, RLENGTH); sub(/ on (table )?/, "", rest); sub(/ (to|from) $/, "", rest)
      if (rest !~ /^(schema|sequence|all|database) /) { n = objlist(rest, objs); for (i = 1; i <= n; i++) apply(T, objs[i], roles, op) }
    }
  }
  buf = ""
}
function deftab_rm(list, roles,   n, a, i, r, out) {
  n = split(list, a, ","); out = ""
  for (i = 1; i <= n; i++) { r = a[i]; gsub(/[" ]/, "", r); if (r != "" && ("," roles ",") !~ ("[, ]" r "[, ]")) out = out "," r }
  return out
}
BEGIN {
  ne = split(exposed, E, " "); for (i = 1; i <= ne; i++) EX[E[i]] = 1
  deffun = "public"; deftab = ""
  if (supa) { deffun = deffun ",anon,authenticated"; deftab = "anon,authenticated" }
}
FNR == 1 { indollar = 0; buf = "" }
{
  line = $0
  if (!indollar) sub(/--.*/, "", line)
  # dollar-quoted bodies ($$ … $$, $tag$ … $tag$) may hold semicolons
  t = line; while (match(t, /\$[A-Za-z_]*\$/)) { indollar = !indollar; t = substr(t, RSTART + RLENGTH) }
  if (buf !~ /[^ \t]/ && line ~ /[^ \t]/) sl = FNR
  buf = buf " " line
  if (!indollar && line ~ /;[ \t]*$/) stmt_done()
}
END {
  for (k in loc) if (EX[sch(k)] && has_api(T, k)) print "route:postgrest-table:" loc[k]
  for (k in floc) if (EX[sch(k)] && has_api(F, k)) print "route:postgrest-rpc:" floc[k]
}
AWK
)"
# rgrep <kind> <ERE> <file list>: prints route:<kind>:<file>:<line> for every matching line
rgrep() { [ -s "$3" ] || return 0; tr '\n' '\0' < "$3" | xargs -0 grep -nHE -e "$2" 2>/dev/null | cut -d: -f1,2 | sed "s|^|route:$1:|"; }
pick() { grep -E "$1" "$TMP/candidates" > "$TMP/pick" || true; echo "$TMP/pick"; }
{
  if has node-express; then
    rgrep express '(^|[^A-Za-z0-9_$.])(app|router|[A-Za-z0-9_]*Router|server|fastify|routes)\.(get|post|put|patch|delete|all|options)\([[:space:]]*["'"'"'`]/|^[[:space:]]*@(Get|Post|Put|Patch|Delete|All)\(' "$(pick '\.(ts|js|mjs|cjs)$')"
  fi
  if has nextjs; then
    # Same detection as grep_patterns.sh (api_route_to_check): export function / const GET…, export const { GET } = …, export { h as GET }
    rgrep nextjs-route '^[[:space:]]*(export[[:space:]]+((async[[:space:]]+)?function|const|let|var)[[:space:]]+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)([^A-Za-z0-9_]|$)|export[[:space:]]+(const[[:space:]]*)?\{([^}]*[^A-Za-z0-9_])?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)([^A-Za-z0-9_]|$))' "$(pick '(^|/)app/(.*/)?route\.(ts|js|mjs|tsx|jsx)$')"
    rgrep nextjs-pages-api '^[[:space:]]*export[[:space:]]+default' "$(pick '(^|/)pages/api/.*\.(ts|js|mjs|tsx|jsx)$')"
    pick '\.(ts|tsx|js|jsx|mjs)$' > /dev/null
    tr '\n' '\0' < "$TMP/pick" | xargs -0 grep -lE "^[[:space:]]*['\"]use server['\"]" 2>/dev/null > "$TMP/actions" || true
    rgrep nextjs-action '^[[:space:]]*export[[:space:]]+((async[[:space:]]+)?function|const[[:space:]]+[A-Za-z0-9_]+[[:space:]]*=[[:space:]]*async)' "$TMP/actions"
  fi
  if has flask || has fastapi; then
    rgrep flask-fastapi '^[[:space:]]*@[A-Za-z_][A-Za-z0-9_.]*\.(route|get|post|put|patch|delete|api_route|websocket)\(' "$(pick '\.py$')"
  fi
  if has django; then
    rgrep django '^[[:space:]]*((re_)?path|url)\(|\.register\(' "$(pick '(^|/)urls\.py$')" | while IFS= read -r r; do
      f="${r#route:django:}"; l="${f##*:}"; f="${f%:*}"; grep -q 'include(' <<< "$(sed -n "${l}p" "$f")" || echo "$r"; done
  fi
  if has laravel; then
    rgrep laravel 'Route::(get|post|put|patch|delete|any|match|options|resource|apiResource)\(' "$(pick '(^|/)routes/.*\.php$')"
  fi
  if has go; then
    rgrep go '\.(HandleFunc|Handle)\([[:space:]]*"|\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any|Options)\([[:space:]]*"/' "$(pick '\.go$')"
  fi
  if has pocketbase; then
    rgrep pocketbase 'routerAdd\(|\.router\.(get|post|put|patch|delete|add)\(' "$(pick '(^|/)pb_hooks/.*\.js$')"
  fi
  if has firebase; then
    rgrep firebase-function '(^|[^A-Za-z0-9_])(https\.)?on(Request|Call)\(|https_fn\.on_(request|call)' "$(pick '\.(ts|js|mjs|cjs|py)$')"
  fi
  if has php-mysql; then
    # Plain PHP: every script that reads the request is an endpoint (Laravel code goes through routes/)
    pick '\.(php|phtml)$' > /dev/null
    grep -viE '(^|/)(phpmyadmin|adminer|phppgadmin)[^/]*/|(^|/)(routes|database|config|resources|tests?)/|(^|/)app/(Http|Models|Providers)/' "$TMP/pick" > "$TMP/php" || true
    while IFS= read -r f; do
      l="$(grep -nE -m1 '\$_(GET|POST|REQUEST|FILES|COOKIE)|php://input' "$f" 2>/dev/null | cut -d: -f1)"
      [ -n "$l" ] && echo "route:php:$f:$l"
    done < "$TMP/php"
  fi
  if has supabase; then
    # PostgREST / Supabase Data API: tables, views and functions served from the exposed schemas, read from the migrations
    grep -E '(^|/)supabase/migrations/[^/]*\.sql$' "$TMP/candidates" > "$TMP/mig" || true
    [ -s "$TMP/mig" ] || grep -E '(^|/)migrations/[^/]*\.sql$' "$TMP/candidates" > "$TMP/mig" || true
    [ -s "$TMP/mig" ] || grep -E '\.sql$' "$TMP/candidates" > "$TMP/mig" || true
    if [ -s "$TMP/mig" ]; then
      exposed_schemas
      SUPA=0; grep -qE '(^|/)supabase/(config\.toml|migrations/)' "$TMP/all" && SUPA=1
      echo "postgrest:exposed_schemas:${EXPOSED_SCHEMAS// /,}:$EXPOSED_SRC" >> "$TMP/notes"
      # sort -V-free chronological order: migration file names start with a timestamp
      sort "$TMP/mig" | tr '\n' '\0' | xargs -0 awk -v exposed="$EXPOSED_SCHEMAS" -v supa="$SUPA" "$PGRST_AWK" 2>/dev/null | sort -t: -k3,3 -k4,4n
    fi
  fi
} | awk '!seen[$0]++' > "$TMP/routes"

echo
echo "### Routes detected (compare with the handlers actually read)"
cut -d: -f2 "$TMP/routes" | sort | uniq -c | awk '{ print "routes:" $2 ":" $1 }'
if [ -s "$TMP/notes" ]; then
  sed 's/^postgrest:exposed_schemas:\([^:]*\):\(.*\)$/# PostgREST \/ Supabase Data API: exposed schemas \1 (source: \2). Functions there are executable by PUBLIC unless EXECUTE is revoked (Supabase also grants anon and authenticated by default): every postgrest-rpc line is callable through \/rpc\/<name>/' "$TMP/notes"
fi
N_ROUTES="$(grep -c . "$TMP/routes")"
echo "routes:total:$N_ROUTES"
cat "$TMP/routes"

# ── Limits hit by the scripts
echo
echo "### Limits hit"
{
  grep -oE '"detect_stack:[^"]*"' <<< "$DETECT" | tr -d '"'
  if [ "${#SAVED[@]}" -gt 0 ]; then
    cat "${SAVED[@]}" 2>/dev/null | grep -E '^# limit:' | sed 's/^# limit://'
  else
    stacks="${STACKS#,}"; stacks="${stacks%,}"
    { bash "$HERE/find_secrets.sh" "$ROOT"; [ -n "$stacks" ] && bash "$HERE/grep_patterns.sh" "$ROOT" "$stacks"; } 2>/dev/null \
      | grep -E '^# limit:' | sed 's/^# limit://'
  fi
} | awk '!seen[$0]++' | sed 's/^/limit:/' > "$TMP/limits"
cat "$TMP/limits"
N_LIMITS="$(grep -c . "$TMP/limits")"
[ "$N_LIMITS" -eq 0 ] && echo "# no limit hit"

echo
N_OTHER="$(grep -c '^other-lang	' "$TMP/classified")"
echo "summary:candidates=$N_CAND excluded_dir_files=$N_EXDIR binary=$N_BIN unreadable=$N_UNR too_large=$N_LARGE depth=$N_DEEP other_lang=$N_OTHER routes=$N_ROUTES limits=$N_LIMITS"
exit 0
