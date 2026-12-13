# Coverage: what was read, what was not

A file that was never read looks exactly like a clean file in a report. The Coverage section is the denominator of the audit: it says how much of the project the findings are drawn from. It is **mandatory**, even when coverage is complete.

## 1. Run `coverage.sh`

```bash
bash "$SKILL_DIR/scripts/coverage.sh" "$TARGET" "<comma-separated stacks>"
```
It runs `detect_stack.sh`, `find_secrets.sh` and `grep_patterns.sh` again (same environment) only to collect their `# limit:` lines. If you saved their output, pass the files instead: `coverage.sh "$TARGET" "<stacks>" secrets.txt patterns.txt` (save them outside `TARGET`, rule 1).

| Line | Meaning |
|---|---|
| `files:<category>:<n>` | candidate files outside excluded directories: `js-ts`, `php`, `python`, `go`, `sql`, `rules-config` (rules, Docker, env, manifests), `templates`, `other-lang` (languages without a checklist), `candidates` (total) |
| `excluded:dir:<n>:<name>` | files under an excluded directory (`node_modules`, `vendor`, `.next`, `dist`, `build`, `venv`, `pb_data`, `coverage`, `EXCLUDE_DIRS`…) |
| `excluded:first_party_vendor:<n>:<path>` | a git-tracked `vendor/` without Composer (`autoload.php`, `composer/`) or Go (`modules.txt`) marker: probably your own code (e.g. a bundled SDK), not scanned by default |
| `excluded:minified` / `binary` | not scanned by the patterns |
| `excluded:unreadable` | permission denied: never scanned by anything |
| `excluded:too_large` | over `MAX_FILE_KB` (1024): scanned by the scripts, too big to read by hand |
| `excluded:depth` | manifests deeper than stack detection looks: a sub-project's stack may be missing |
| `excluded_file:<reason>:<path>` | each unreadable, too large or too deep file |
| `routes:<kind>:<n>`, `route:<kind>:<file>:<line>` | HTTP route / handler declarations (Express, NestJS, Next.js route handlers, `pages/api`, Server Actions, Flask/FastAPI decorators, Django `urls.py`, Laravel `routes/`, Go `HandleFunc` / Gin / Echo / chi, PocketBase `routerAdd`, Firebase `onRequest` / `onCall`, plain PHP scripts reading `$_GET` / `$_POST` / `php://input`; Supabase / PostgREST: `postgrest-table` = table or view in an exposed schema reachable by an API role, `postgrest-rpc` = function in an exposed schema still executable by `PUBLIC` / `anon` / `authenticated`, both read from the SQL migrations in order) |
| `limit:<script>:<kind>:<subject>:<detail>:<lift>` | a limit hit by a script, with how to lift it |
| `summary:…` | the totals, for the summary line |

Route detection is a heuristic: dynamic registration, other routers (tRPC, GraphQL resolvers, Remix, SvelteKit, Rails…) are not counted. Add the ones you find while reading to the "detected" column and say they were found by hand. `include()` lines in Django `urls.py` are mounts, not routes. PostgREST entry points come from the migrations only: grants made outside them (dashboard, manual SQL) are not seen, so confirm with `scan_rls.sql` when the user gives access to their database.

## 2. Keep a ledger while reading

From step 4 on, note for every file: **read in full**, **read in part** (which lines / functions) or **not read**. For every `route:` line: **reviewed** (handler read end to end, including its middleware / dependencies / guards and the data access it calls) or **not reviewed**. Grepping a file is not reading it. Sub-agents return their own ledger; merge them.

## 3. Rules

- Anything not read is **Not verified**: list it in the Coverage section (unreviewed routes one by one, unread files by folder when there are many). Never write "no issue found" for it, and never count it among the strengths.
- A finding, a strength or a "no issue" statement is only about what was read.
- The score only covers what was read: never round it up for what was not.
- The coverage statement goes in the header table and next to the score.

## 4. Coverage status

| Status | When |
|---|---|
| **Complete** | every detected route reviewed, every candidate file in the sensitive areas of step 5 read, no unreadable file, no limit hit that could hide Critical/High leads |
| **Partial** | some routes not reviewed, some sensitive files not read, or a limit hit that was not lifted |
| **Limited** | less than half of the detected routes reviewed, unreadable files in application code, or a whole stack only scanned by the scripts |

Statement format: `Coverage: partial: 41/52 routes reviewed, 212 of 1,289 candidate files read by hand (all scanned by the scripts), 2 limits hit, 3 files unreadable.`

## 5. Limits: consequence and how to lift

| Limit (`kind`) | Consequence | How to lift it |
|---|---|---|
| `grep_patterns:truncated` | Medium/Low/Info leads beyond `MAX_PER_PATTERN` (40) not shown for that pattern | rerun `grep_patterns.sh` with `MAX_PER_PATTERN=0` (or `MAX_PER_PATTERN=200`) for that stack |
| `find_secrets:git_history` | older commits matching a key format not listed | rerun with `HISTORY_MAX=0` |
| `find_secrets:no_git` | history and tracked `.env` files not checked | audit a git clone of the project |
| `find_secrets:depth` | `.env` files deeper than 3 levels not checked against `.gitignore` | rerun `find_secrets.sh` on their folder |
| `detect_stack:depth` | a sub-project's stack may be missing, so its checklist was not loaded | rerun `detect_stack.sh` on the subfolder, or add the stack by hand |
| `detect_stack:sql_cap` | only 50 SQL files read for MySQL detection | add `mysql` to the stack list if the schema is MySQL |
| `first_party_vendor` (`excluded:first_party_vendor`, `limit:…:first_party_vendor`) | first-party code under `vendor/` not scanned | rerun the three scripts with `INCLUDE_VENDOR=1` (this also scans any third-party `vendor/`) |
| `excluded:dir` | third-party or build output not audited | covered by the dependency audit; if a `build/` or `dist/` folder holds your own source, read it by hand |
| `excluded:unreadable` | never scanned | rerun with read access, or list the files as Not verified |
| `excluded:too_large` | scanned, not read by hand | check whether it is generated; read the parts the leads point to |
| `files:other-lang` | no checklist for that language | `common.md` only; say so under Not verified |

Lifting a limit is worth it when the subject matters (an injection or auth pattern, a secrets history): rerun, then update the ledger. Otherwise keep the limit in the report with its consequence.
