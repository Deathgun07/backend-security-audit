# Backend security audit: {{PROJECT_NAME}}

<!-- Translate every heading and label into the language of the user's request. -->

| | |
|---|---|
| **Date** | {{YYYY-MM-DD}} |
| **Audited commit** | `{{SHORT_HASH}}` ({{BRANCH}}) |
| **Detected stacks** | {{STACKS}} |
| **Scope** | Local repository code{{+ local Postgres / user's Supabase project / MySQL server, if a database scan was run}} |
| **Out of scope** | {{e.g. infrastructure, unexported dashboard settings, dynamic testing}} |
| **Coverage** | {{Complete / Partial / Limited}}: {{r}}/{{R}} routes reviewed, {{f}} of {{F}} candidate files read by hand, {{L}} limits hit (see [Coverage](#coverage)) |

> Read-only static analysis: no project file was modified. Fixes are proposed as diffs.

<!-- If SECURITY_AUDIT.md is not ignored by git (git check-ignore) or by .dockerignore when a Dockerfile copies the context, add:
> ⚠️ This report is not in `.gitignore` / `.dockerignore`: it lists the project's weaknesses. Add `SECURITY_AUDIT*.md` to both before committing or building an image.
-->

## Summary

**Score: {{SCORE}}/100** ({{coverage: complete / partial: 41/52 routes reviewed}}). {{one-sentence verdict}}

| Severity | Confirmed | To verify |
|---|---|---|
| 🔴 Critical | {{n}} | {{n}} |
| 🟠 High | {{n}} | {{n}} |
| 🟡 Medium | {{n}} | {{n}} |
| 🔵 Low | {{n}} | {{n}} |
| ⚪ Info | {{n}} | {{n}} |

<!-- Score = 100 − (25×Critical + 10×High + 4×Medium + 1×Low) for confirmed findings,
     half the weights for "to verify", Info = 0. Floor 0. -->

## Coverage

<!-- Mandatory. Built from scripts/coverage.sh and your reading ledger (checklists/coverage.md).
     A file or route that was not read is never "clean": it is listed here as Not verified. -->

**{{Complete / Partial / Limited}}.** {{one sentence: what the findings are drawn from and what is missing}}

### Files
| Category | Candidate files (scanned by the scripts) | Read by hand |
|---|---|---|
| JS / TS | {{n}} | {{n}} |
| PHP | {{n}} | {{n}} |
| SQL | {{n}} | {{n}} |
| Rules / config | {{n}} | {{n}} |
| **Total** | **{{F}}** | **{{f}}** |

| Excluded | Files | Reason and consequence |
|---|---|---|
| `node_modules/` | {{n}} | third-party code: covered by the dependency audit only |
| Binary | {{n}} | not scanned |
| Unreadable | {{n}} | `{{path}}`: permission denied, never scanned |
| Too large (> 1024 KB) | {{n}} | `{{path}}`: scanned by the scripts, not read by hand |
| Beyond detection depth | {{n}} | `{{path}}`: stack of this sub-project may be missing |

### Routes
| Kind | Detected | Reviewed |
|---|---|---|
| {{express / nextjs-route / php / …}} | {{n}} | {{n}} |
| **Total** | **{{R}}** | **{{r}}** |

Not reviewed (Not verified):
| Route | Location | Why not reviewed |
|---|---|---|
| `{{POST /api/x}}` | `{{file}}:{{line}}` | {{time box / generated code / out of scope}} |

### Limits hit
| Limit | Consequence | How to lift it |
|---|---|---|
| `grep_patterns` truncated `{{label}}` ({{40 of 120}} {{Info}}) | {{80 leads not shown}} | rerun with `MAX_PER_PATTERN=0` (or `MAX_PER_PATTERN=200`) |
| {{none}} | | |

## Changes since the previous audit

<!-- Only when a previous SECURITY_AUDIT.md existed (re-audit). Otherwise remove this section. -->

**Score: {{OLD}}/100 → {{NEW}}/100** (previous audit: {{date}}, commit `{{hash}}`)

| ID | Title | Previous status | Now |
|---|---|---|---|
| SEC-01 | {{title}} | Confirmed | ✅ Fixed (`{{file}}:{{line}}`) |
| SEC-02 | {{title}} | Confirmed | ❌ Still present |
| SEC-NN | {{title}} | — | 🆕 New |

### Fixes applied
- **SEC-01**: {{what changed, with file:line of the fix}}

## Summary table

| ID | Severity | Title | OWASP | Location | Status |
|---|---|---|---|---|---|
| SEC-01 | Critical | {{short title}} | A01 | `{{file}}:{{line}}` | Confirmed |

## Findings

### SEC-01: {{Title}}

- **Severity**: {{Critical / High / Medium / Low / Info}}
- **OWASP category**: {{A0x — name}}
- **Location**: `{{file}}:{{line}}`
- **Status**: {{Confirmed | To verify manually: what to check and how}}

**Evidence**
```{{language}}
{{exact excerpt, 3 to 10 lines, line numbers as a prefix; secrets masked: sk_liv…****}}
```

**Concrete impact**
{{Who can do what, from where, with what consequences. E.g. "Any anonymous visitor can read all 2,000 invoices via GET /rest/v1/invoices with the public anon key."}}

**Proposed fix**
```diff
--- a/{{file}}
+++ b/{{file}}
@@ {{line}} @@
-{{vulnerable line}}
+{{fixed line}}
```
{{Out-of-code actions if needed: key rotation, migration to apply, dashboard setting.}}

---

## Strengths

- {{Good practice observed, with the file as evidence. E.g. "PocketBase queries are parameterized with pb.filter() (lib/data.ts:42)."}}

## Fix priorities

1. **SEC-0x**: {{concrete action}} ({{estimated effort: 5 min / 1 h / 1 day}})
2. …
3. …
4. …
5. …

## Appendices

### Commands run
```
{{detect_stack.sh, find_secrets.sh, grep_patterns.sh, coverage.sh, dependency audit, scan_rls.sql / scan_mysql.sql}}
```

### Discarded leads (false positives)
| Location | Pattern | Reason |
|---|---|---|
| `{{file}}:{{line}}` | {{pattern}} | {{e.g. public anon key, test file, example value}} |

### Not verified
- {{What could not be checked and why: missing tool, no database access, configuration outside the repository.}}
- {{Every file and route not read: see Coverage.}}
