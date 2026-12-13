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
#   limit:<script>:<kind>:<subject>:<detail>:<how to lift it>   every limit hit by the scripts
#   summary:<key>=<value> …               one line for the report
# Environment: EXCLUDE_DIRS, NO_RG, MAX_PER_PATTERN, HISTORY_MAX (passed to the other scripts),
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
if [ -n "${EXCLUDE_DIRS:-}" ]; then IFS=',' read -ra _extra <<< "$EXCLUDE_DIRS"; EXCL_DIRS+=("${_extra[@]}"); fi
PRUNE=(-name "${EXCL_DIRS[0]}"); for d in "${EXCL_DIRS[@]:1}"; do PRUNE+=(-o -name "$d"); done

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
# rgrep <kind> <ERE> <file list>: prints route:<kind>:<file>:<line> for every matching line
rgrep() { [ -s "$3" ] || return 0; tr '\n' '\0' < "$3" | xargs -0 grep -nHE -e "$2" 2>/dev/null | cut -d: -f1,2 | sed "s|^|route:$1:|"; }
pick() { grep -E "$1" "$TMP/candidates" > "$TMP/pick" || true; echo "$TMP/pick"; }
{
  if has node-express; then
    rgrep express '(^|[^A-Za-z0-9_$.])(app|router|[A-Za-z0-9_]*Router|server|fastify|routes)\.(get|post|put|patch|delete|all|options)\([[:space:]]*["'"'"'`]/|^[[:space:]]*@(Get|Post|Put|Patch|Delete|All)\(' "$(pick '\.(ts|js|mjs|cjs)$')"
  fi
  if has nextjs; then
    rgrep nextjs-route '^[[:space:]]*export[[:space:]]+((async[[:space:]]+)?function|const)[[:space:]]+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)([^A-Za-z0-9_]|$)' "$(pick '(^|/)app/(.*/)?route\.(ts|js|mjs|tsx|jsx)$')"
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
} | awk '!seen[$0]++' > "$TMP/routes"

echo
echo "### Routes detected (compare with the handlers actually read)"
cut -d: -f2 "$TMP/routes" | sort | uniq -c | awk '{ print "routes:" $2 ":" $1 }'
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
