#!/usr/bin/env bash
# find_secrets.sh — looks for hardcoded secrets, .env files tracked by git and traces in git history.
# Usage: find_secrets.sh [project_dir]
# Output: file:line:type:severity   (the secret value is NEVER printed). Lines starting with "#" are headings.
#   Lines "# limit:<script>:<kind>:<subject>:<detail>:<how to lift it>" name every limit hit (collected by coverage.sh).
# Environment: EXCLUDE_DIRS=archives,old (extra directories to skip), NO_RG=1 (force grep),
#   INCLUDE_VENDOR=1 (scan vendor/ folders too; a git-tracked vendor/ without Composer/Go markers is reported as a limit),
#   HISTORY_MAX (commits listed per history pattern, default 500, 0 = no limit).
# Requires: bash ≥ 4, grep, git (optional), ripgrep (optional, faster). Read-only.
set -uo pipefail

ROOT="${1:-.}"
HISTORY_MAX="${HISTORY_MAX:-500}"
cd "$ROOT" 2>/dev/null || { echo "directory not found: $ROOT" >&2; exit 1; }

EXCL_DIRS=(node_modules vendor .git .next dist build venv .venv __pycache__ pb_data coverage .claude)
if [ "${INCLUDE_VENDOR:-0}" = 1 ]; then _k=(); for d in "${EXCL_DIRS[@]}"; do [ "$d" = vendor ] || _k+=("$d"); done; EXCL_DIRS=("${_k[@]}"); fi
if [ -n "${EXCLUDE_DIRS:-}" ]; then IFS=',' read -ra _extra <<< "$EXCLUDE_DIRS"; EXCL_DIRS+=("${_extra[@]}"); fi
# Noisy files: lockfiles, minified sources, env examples
EXCL_FILES=('*.lock' 'bun.lockb' 'package-lock.json' 'pnpm-lock.yaml' 'yarn.lock' 'composer.lock' '*.min.js' '*.map' '.env.example' '.env.sample' '.env.template' 'SECURITY_AUDIT.md')

HAS_RG=false; [ "${NO_RG:-0}" != 1 ] && command -v rg >/dev/null 2>&1 && HAS_RG=true
IS_GIT=false; git rev-parse --is-inside-work-tree >/dev/null 2>&1 && IS_GIT=true
# Test / fixture / benchmark paths: generic "password = ..." findings there are downgraded to Low
TEST_PATHS='(^|/)(tests?|specs?|__tests__|fixtures?|essais?|bench|benchmarks?)/|[.](test|spec)[.][A-Za-z]+$'


# scan <type> <severity> <ERE regex> [i]  → prints file:line:type:severity
scan() {
  local type="$1" sev="$2" re="$3" ci="${4:-}" args=()
  if $HAS_RG; then
    args=(-n --no-heading --hidden --no-ignore -o -e "$re")
    [ "$ci" = i ] && args+=(-i)
    for d in "${EXCL_DIRS[@]}"; do args+=(-g "!$d/"); done
    for f in "${EXCL_FILES[@]}"; do args+=(-g "!$f"); done
    rg "${args[@]}" . 2>/dev/null
  else
    args=(-rnoE -I)
    [ "$ci" = i ] && args+=(-i)
    for d in "${EXCL_DIRS[@]}"; do args+=(--exclude-dir="$d"); done
    for f in "${EXCL_FILES[@]}"; do args+=(--exclude="$f"); done
    grep "${args[@]}" -e "$re" . 2>/dev/null
  fi | cut -d: -f1,2 | sort -u | sed 's|^\./||' | while IFS= read -r loc; do printf '%s:%s:%s\n' "$loc" "$type" "$sev"; done
}

# All scans first, then split: committed / tracked files vs. local files ignored by git
ALL_SECRETS="$(
scan "private_key"            Critical '-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY'
scan "stripe_sk_live"        Critical '(sk|rk)_live_[0-9a-zA-Z]{16,}'
scan "stripe_sk_test"        Low    'sk_test_[0-9a-zA-Z]{16,}'
scan "aws_access_key"        Critical 'AKIA[0-9A-Z]{16}'
scan "github_token"          Critical 'gh[pousr]_[A-Za-z0-9]{36,}'
scan "slack_token"           High    'xox[abprs]-[A-Za-z0-9-]{10,}'
scan "google_api_key"        Medium  'AIza[0-9A-Za-z_-]{35}'
scan "openai_anthropic_key"  Critical 'sk-(ant-|proj-)?[A-Za-z0-9_-]{32,}'
scan "firebase_service_account" Critical '"type"\s*:\s*"service_account"'
scan "django_secret_key"     High    'django-insecure-[A-Za-z0-9!@#$%^&*(=+_-]{20,}'
scan "laravel_app_key"       High    'APP_KEY=base64:[A-Za-z0-9+/=]{30,}'
scan "jwt_to_decode"         High    'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
scan "supabase_secret_key"   Critical 'sb_secret_[A-Za-z0-9_-]{20,}'
scan "db_url_with_password"      High    '(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|amqp)://[^:/"'"'"' ]+:[^@"'"'"' ]{3,}@'
scan "hardcoded_password_or_key"     High    '(password|passwd|pwd|mot_?de_?passe|mdp|secret|api_?key|access_?token|auth_?token|client_secret)["'"'"']?\s*[:=]>?\s*["'"'"'][^"'"'"'${}<>[:space:]]{6,}["'"'"']' i
scan "secret_key_flask"      High    'SECRET_KEY["'"'"'\]]*\s*=\s*["'"'"'][^"'"'"']+["'"'"']'
)"

# local_ignored <file>: true if the project is a git repo and the file is untracked AND ignored
declare -A LOCAL_CACHE=()
local_ignored() {
  $IS_GIT || return 1
  if [ -z "${LOCAL_CACHE[$1]:-}" ]; then
    if ! git ls-files --error-unmatch -- "$1" >/dev/null 2>&1 && git check-ignore -q -- "$1" 2>/dev/null; then
      LOCAL_CACHE[$1]=yes; else LOCAL_CACHE[$1]=no; fi
  fi
  [ "${LOCAL_CACHE[$1]}" = yes ]
}
# Documentation placeholders in a connection URL ([YOUR-PASSWORD], <password>, ${DB_PASSWORD}, xxx, example hosts)
DB_PLACEHOLDER='://[^:/@]*:(example|placeholder|dummy|your[-_a-z]*|<[^>@]*>|\[[^]@]*\]|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_]+%|x{3,}|\*{3,}|\.\.\.)@|://[^@]*@[^/]*example\.(com|org|net|co)|(user(name)?|utilisateur|<[^>]*>):[^@]*@host'
# Weak default passwords (password, motdepasse, changeme, postgres, root...): a placeholder in docs, a real risk elsewhere
DB_WEAK='://[^:/@]*:(pass(word)?|passwd|pwd|mot_?de_?passe|motdepasse|mdp|secret|changeme|change_?me|admin|root|postgres|mysql|123456|12345678|test)@'
DOC_PATHS='(^|/)(docs?/|README|CHANGELOG|CONTRIBUTING)|\.(md|mdx|rst|adoc|txt)$'
# jwt_kind <line>: Supabase-style JWT role read from the payload (decoded locally, never verified nor printed)
jwt_kind() {
  local t p role worst=""
  while IFS= read -r t; do
    p="$(cut -d. -f2 <<< "$t" | tr '_-' '/+')"
    while [ $(( ${#p} % 4 )) -ne 0 ]; do p+="="; done
    role="$(printf '%s' "$p" | { base64 -d 2>/dev/null || base64 -D 2>/dev/null; } | tr -d '\n' | grep -oE '"role"[[:space:]]*:[[:space:]]*"[A-Za-z_]+"' | head -1 | sed -E 's/.*"([A-Za-z_]+)"$/\1/')"
    case "$role" in
      service_role) worst=service_role ;;
      anon) [ -n "$worst" ] || worst=anon ;;
      *) [ "$worst" = service_role ] || worst=other ;;
    esac
  done < <(grep -oE 'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}' <<< "$1")
  echo "${worst:-other}"
}
lower() { case "$1" in Critical) echo Medium ;; High|Medium) echo Low ;; *) echo "$1" ;; esac; }

LOCAL_LINES=()
echo "### Hardcoded secrets in files"
while IFS= read -r line; do
  [ -n "$line" ] || continue
  file="${line%%:*}"; rest="${line#*:}"; lno="${rest%%:*}"; rest="${rest#*:}"; type="${rest%%:*}"; sev="${rest#*:}"
  # Generic password/key assignments in test paths: Low (real key formats keep their own type and severity)
  if [ "$type" = hardcoded_password_or_key ] && [[ "$file" =~ $TEST_PATHS ]]; then sev=Low; fi
  # Obvious documentation placeholders: Info. JWTs: the role claim decides (service_role = High, anon = public key, Info)
  if [ "$type" = db_url_with_password ]; then
    src_line="$(sed -n "${lno}p" "$file" 2>/dev/null)"
    if grep -qiE -- "$DB_PLACEHOLDER" <<< "$src_line"; then
      type=db_url_placeholder; sev=Info
    elif grep -qiE -- "$DB_WEAK" <<< "$src_line"; then
      # Same weak word: documentation example (Info) vs a default password left in config or code (Medium, to verify)
      if [[ "$file" =~ $DOC_PATHS ]]; then type=db_url_placeholder; sev=Info; else type=db_url_weak_password; sev=Medium; fi
    fi
  elif [ "$type" = jwt_to_decode ]; then
    case "$(jwt_kind "$(sed -n "${lno}p" "$file" 2>/dev/null)")" in
      service_role) type=jwt_service_role; sev=High ;;
      anon) type=jwt_anon_key; sev=Info ;;
    esac
  fi
  if local_ignored "$file"; then LOCAL_LINES+=("$file:$lno:$type:$(lower "$sev")")
  else echo "$file:$lno:$type:$sev"; fi
done <<< "$ALL_SECRETS"

if [ "${#LOCAL_LINES[@]}" -gt 0 ]; then
  echo
  echo "### Secrets in local files ignored by git (not committed)"
  printf '%s\n' "${LOCAL_LINES[@]}"
fi

if [ "${INCLUDE_VENDOR:-0}" != 1 ] && $IS_GIT; then
  find . \( -name node_modules -o -name .git \) -prune -o -type d -name vendor -print -prune 2>/dev/null | sed 's|^\./||' | sort \
    | while IFS= read -r v; do
        { [ -f "$v/autoload.php" ] || [ -d "$v/composer" ] || [ -f "$v/modules.txt" ]; } && continue
        [ -n "$(git ls-files -- "$v" 2>/dev/null | head -1)" ] \
          && echo "# limit:find_secrets:first_party_vendor:$v/:git-tracked vendor folder without Composer or Go vendoring markers (first-party code?) not scanned:INCLUDE_VENDOR=1"
      done
fi

echo
echo "### .env files tracked by git"
[ -f .gitignore ] || echo ".gitignore:0:no_gitignore:Medium"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  PREFIX="$(git rev-parse --show-prefix)"
  git ls-files -- . | grep -E '(^|/)\.env(\.[A-Za-z0-9_-]+)?$' | grep -vE '\.(example|sample|template|dist)$' \
    | while read -r f; do echo "${f#"$PREFIX"}:0:env_tracked_by_git:Critical"; done
  # .env present but not ignored
  for f in $(find . -maxdepth 3 -name '.env*' -not -path '*/node_modules/*' -type f 2>/dev/null | grep -vE '\.(example|sample|template|dist)$'); do
    git check-ignore -q "$f" || echo "${f#./}:0:env_not_gitignored:High"
  done
  deep_env="$(find . \( -name node_modules -o -name vendor -o -name .git \) -prune -o -type f -name '.env*' -print 2>/dev/null | awk -F/ 'NF > 4' | grep -cvE '\.(example|sample|template|dist)$')"
  [ "$deep_env" -gt 0 ] && echo "# limit:find_secrets:depth:.env not ignored:$deep_env .env files deeper than 3 levels not checked against .gitignore:rerun find_secrets.sh on their folder"

  echo
  echo "### Git history (commits that added/removed a secret)"
  # .env files added at some point in history (even if deleted since)
  git log --all --diff-filter=A --name-only --pretty=format:'%h' -- . 2>/dev/null \
    | awk '/^[0-9a-f]{7,}$/{c=$0;next} /(^|\/)\.env(\.[A-Za-z0-9_-]+)?$/ && !/\.(example|sample|template|dist)$/ {print $0":commit "c":env_in_git_history:Critical"}'
  # High-confidence patterns in diffs (HISTORY_MAX commits listed per pattern, the cap is reported)
  maxc=(); [ "$HISTORY_MAX" -gt 0 ] 2>/dev/null && maxc=(--max-count="$HISTORY_MAX")
  for np in 'stripe_live|(sk|rk)_live_[0-9a-zA-Z]{16,}' 'aws_access_key|AKIA[0-9A-Z]{16}' 'private_key|PRIVATE KEY-----' \
            'supabase_secret|sb_secret_[A-Za-z0-9_-]{20,}' 'jwt|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.' 'github_token|gh[pousr]_[A-Za-z0-9]{36,}'; do
    name="${np%%|*}"; pat="${np#*|}"
    hits="$(git log --all -E -G"$pat" ${maxc[@]+"${maxc[@]}"} --pretty=format:'%h' -- . 2>/dev/null)"
    [ -n "$hits" ] || continue
    while read -r c; do [ -n "$c" ] && echo "commit $c:0:history_pattern[$pat]:High"; done <<< "$hits"
    if [ "$HISTORY_MAX" -gt 0 ] 2>/dev/null && [ "$(grep -c . <<< "$hits")" -ge "$HISTORY_MAX" ]; then
      echo "# limit:find_secrets:git_history:$name:$HISTORY_MAX commits listed (cap reached), older matches not shown:HISTORY_MAX=0"
    fi
  done
else
  echo "(not a git repository: step skipped)"
  echo "# limit:find_secrets:no_git:history:not a git repository, tracked .env files and git history not checked:run on a git clone of the project"
fi

echo
echo "### Docker build context"
# COPY/ADD of the whole context without a .dockerignore (or one that lets .env through) ships local secrets
while IFS= read -r df; do
  [ -n "$df" ] || continue
  cl="$(grep -nE '^[[:space:]]*(COPY|ADD)[[:space:]]+(--[^ ]+[[:space:]]+)*\.[[:space:]]' "$df" | head -1 | cut -d: -f1)"
  [ -n "$cl" ] || continue
  ctx="$(dirname "$df")"; di="$ctx/.dockerignore"; issue=""
  if [ ! -f "$di" ]; then issue=docker_context_without_dockerignore
  elif ! grep -qE '\.env' "$di"; then issue=dockerignore_missing_env; fi
  [ -n "$issue" ] || continue
  echo "${df#./}:$cl:$issue:Medium"
  # Name (never print) the .env files that end up in the build context
  find "$ctx" -maxdepth 3 \( -name node_modules -o -name .git \) -prune -o -type f -name '.env*' -print 2>/dev/null \
    | grep -vE '\.(example|sample|template|dist)$' | sed 's|^\./||' | sort \
    | while IFS= read -r e; do echo "$e:0:env_file_in_docker_context:Info"; done
done < <(find . \( -name node_modules -o -name .git -o -name vendor \) -prune -o -type f -name 'Dockerfile*' -print 2>/dev/null | sort)
