# postgrest

Self-hosted PostgREST project (no Supabase): only the `api` schema is served (`PGRST_DB_SCHEMAS`). `tests/run_tests.sh` checks the stack detection, the PostgREST entry points counted by `coverage.sh` (tables granted to an API role, functions still executable by `PUBLIC`) and that tables without RLS outside the exposed schema are not reported as Critical.
