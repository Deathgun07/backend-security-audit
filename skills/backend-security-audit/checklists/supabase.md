# Supabase checklist

Sources: `supabase/migrations/*.sql`, `supabase/seed.sql`, `supabase/config.toml`, client code (`createClient`), and if the user provides access to **their** database: output of `scripts/scan_rls.sql`.
Reminder: the `anon` key is public. Anything `anon`/`authenticated` can do via PostgREST, anyone can do with `curl`. RLS is the only barrier.
Self-hosted **PostgREST** (no Supabase) is audited with this checklist too (`detect_stack.sh` reports `infra: postgrest`): same model (grants, RLS, `/rpc/`), with the anon role named by `PGRST_DB_ANON_ROLE` / `db-anon-role` instead of `anon`. Only the **exposed schemas** are served: `[api] schemas` in `supabase/config.toml`, `PGRST_DB_SCHEMAS` / `db-schemas` (default `public`; the Supabase dashboard can expose more: to verify).

## S1. Table without RLS — Critical (A01)
- **Look for**: `create table` in migrations without a matching `alter table ... enable row level security`; section 1 of `scan_rls.sql`.
- **Impact**: read/write/delete of the whole table with the anon key.
```sql
-- ❌
create table public.invoices (id uuid primary key, user_id uuid, amount int);
-- ✅
create table public.invoices (id uuid primary key, user_id uuid references auth.users not null, amount int);
alter table public.invoices enable row level security;
create policy "owner read" on public.invoices for select to authenticated
  using ((select auth.uid()) = user_id);
```
- Exception: table intentionally private with no `grant` to anon/authenticated → Low (defense in depth).
- `table_without_rls` is Critical only for tables in an exposed schema. A table in another schema (e.g. `private`) is reported as `table_without_rls_unexposed_schema` (Low, **to verify**): check that the schema is not added to the exposed schemas in production and that no `grant` / view / `security definer` function exposes it.

## S2. Policy `USING (true)` / `WITH CHECK (true)` — High to Critical (A01)
- `for select using (true)`: public read — acceptable only for truly public data (catalog). Otherwise High.
- `for update/delete using (true)` or `with check (true)`: Critical.
```sql
-- ❌
create policy "update" on profiles for update using (true);
-- ✅
create policy "update self" on profiles for update to authenticated
  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);
```
- UPDATE policy without `WITH CHECK`: the user can reassign the row to another `user_id` → Medium.

## S3. Write allowed to `anon` — Critical (A01)
- **Look for**: `to anon` / `to public` on `insert|update|delete|all`; policies without a `to` clause (= `public`, includes anon).
```sql
-- ❌ (no "to" → public)
create policy "insert" on comments for insert with check (true);
-- ✅
create policy "insert signed-in" on comments for insert to authenticated
  with check ((select auth.uid()) = author_id);
```
- Legitimate exception: contact/newsletter form → require constraints (`check (length(msg) < 2000)`), rate limiting, captcha. Rate as Medium.

## S4. `SECURITY DEFINER` without `search_path` — High (A01/A08)
A DEFINER function runs with the rights of its owner (often `postgres`) and **bypasses RLS**.
```sql
-- ❌
create function public.get_user_email(uid uuid) returns text
language sql security definer as $$ select email from auth.users where id = uid $$;
-- ✅
create function private.get_user_email(uid uuid) returns text
language sql security definer set search_path = '' as $$
  select email from auth.users where id = uid and uid = (select auth.uid())
$$;
revoke execute on function private.get_user_email from public, anon;
```
Also check: does the function check `auth.uid()` internally? Is it in an exposed schema (`public`)?

## S5. Views without `security_invoker` — High (A01)
A view runs with the rights of its creator → bypasses RLS on the underlying tables.
```sql
-- ❌
create view public.orders_summary as select user_id, sum(total) from orders group by 1;
-- ✅ (Postgres 15+)
create view public.orders_summary with (security_invoker = true) as ...;
-- or: revoke select on public.orders_summary from anon, authenticated;
```
Materialized views have no RLS: never expose them in `public` if they contain private data.

## S6. Public storage buckets / storage policies — Medium to High (A01)
- `public = true`: any file readable by URL without auth. Fine for avatars/public images, not for invoices, ID documents, documents.
- Policies on `storage.objects` that do not filter on `bucket_id` **and** the owner:
```sql
-- ❌
create policy "upload" on storage.objects for insert to authenticated with check (true);
-- ✅
create policy "upload personal folder" on storage.objects for insert to authenticated
  with check (bucket_id = 'docs' and (storage.foldername(name))[1] = (select auth.uid())::text);
```
- Bucket without `allowed_mime_types` / `file_size_limit`: Low (uploading HTML/SVG = XSS if served inline).

## S7. Exposed RPCs — Medium to Critical (A01)
Any function in an exposed schema is callable via `POST /rest/v1/rpc/<name>` (PostgREST: `/rpc/<name>`) by anon if `EXECUTE` is not revoked: Postgres grants it to `PUBLIC` by default, and Supabase also grants it to `anon` and `authenticated` through default privileges, so `revoke ... from public` alone is not enough on Supabase. `coverage.sh` lists them as `route:postgrest-rpc` (and tables / views served by the API as `route:postgrest-table`): review each one like an HTTP route.
- **Look for**: `create function public.` in migrations, section 5 of `scan_rls.sql`, `.rpc('...')` calls.
- DEFINER function that modifies data (credits, roles, payments) callable by anon/authenticated without internal checks → Critical.
```sql
-- ✅
revoke execute on function public.add_credits(uuid,int) from public, anon, authenticated;
grant execute on function public.add_credits(uuid,int) to service_role;
```

## S8. `service_role` key on the client side — Critical (A02)
- **Look for**: `service_role`, `SUPABASE_SERVICE_ROLE_KEY` in a `"use client"` file, a component, a mobile bundle (Expo/React Native), a `NEXT_PUBLIC_*` / `EXPO_PUBLIC_*` / `VITE_*` variable.
```ts
// ❌ components/Admin.tsx ("use client")
const supabase = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);
// ✅ lib/supabase/admin.ts
import "server-only";
export const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!, { auth: { persistSession: false } });
```
- Server-side use of service_role: check that the code itself verifies the user (RLS no longer applies).

## S9. Modifiable `role` / `is_admin` columns in `profiles` — Critical (A01)
An "the user updates their profile" policy + a `role` column in the same table = privilege escalation:
`supabase.from('profiles').update({ role: 'admin' }).eq('id', myId)`.
```sql
-- ✅ option 1: column-level grants
revoke update on public.profiles from authenticated;
grant update (full_name, avatar_url, bio) on public.profiles to authenticated;
-- ✅ option 2: blocking trigger
create function private.block_role_change() returns trigger language plpgsql set search_path = '' as $$
begin
  if new.role is distinct from old.role and (select auth.role()) <> 'service_role' then
    raise exception 'role change forbidden';
  end if; return new;
end $$;
create trigger t_block_role before update on public.profiles for each row execute function private.block_role_change();
```
Same for `plan`, `credits`, `balance`, `is_verified`, `organization_id`.

## S10. `user_metadata` in policies — High (A01)
`auth.jwt() -> 'user_metadata'` is **modifiable by the user** (`supabase.auth.updateUser({ data: { role: 'admin' } })`). Use `app_metadata` (modifiable only server-side) or a roles table.
```sql
-- ❌ using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')
-- ✅ using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
```

## S11. `getSession()` on the server side — Medium (A07)
`supabase.auth.getSession()` reads the cookie without revalidating the JWT. On the server side (route, server action, middleware) use `auth.getUser()` (or `getClaims()` with signature verification).

- Same trap for brute force: a rate limit applied by an application route that the browser calls before `supabase.auth.signInWithPassword()` is bypassable, since the attacker calls the Auth API directly. Only the Supabase Auth limits (`supabase/config.toml` `[auth.rate_limit]`, dashboard) or a proxy count.

## S12. Edge Functions — Medium to High (A01/A07)
- `verify_jwt = false` in `supabase/config.toml`: the function must then verify by itself (signed Stripe webhook, etc.).
- Function using service_role without reading the calling user.
- `Access-Control-Allow-Origin: *` with cookies/credentials.

## S13. Auth config (`supabase/config.toml`) — Low to Medium (A07)
`enable_confirmations = false` in prod, `minimum_password_length < 8`, `double_confirm_changes = false`, overly broad redirect URLs (`additional_redirect_urls = ["https://*"]`).

## S14. Shared database role (PostgREST next to a backend) — High to Critical (A01/A05)
RLS and grants only protect anything if PostgREST requests run as **distinct, low-privilege roles** (`anon`, `authenticated`, or the `PGRST_DB_ANON_ROLE` role) while the backend uses its own account. When PostgREST connects with the same role as the backend, or a setup/install script rewrites the roles into one account, every assumption built on `anon` / `authenticated` / `service_role` breaks: the public API gets the backend's rights (often table owner, which bypasses RLS unless `force row level security`).
- **Detect**: setup / install / entrypoint scripts (`setup.sh`, `install.sh`, `docker-entrypoint*`, Dockerfile `RUN`) that run `sed` or string replacement on migrations to replace `anon`, `authenticated` or `service_role` by a single account; `PGRST_DB_ANON_ROLE` / `db-anon-role` equal to the user of `PGRST_DB_URI` / `db-uri` or to the backend's `DATABASE_URL` user; `db-uri` connecting as `postgres` / a superuser / the table owner; `grant anon to <backend_user>` style role memberships.
- **Check**: who owns the tables (owner bypasses RLS), `alter table ... force row level security`, the effective role of an anonymous request (`select current_user` through a test RPC, on the user's own local stack only).
- **Pre-request hooks** (`db-pre-request` / `PGRST_DB_PRE_REQUEST`) that allow or deny based on a regex over `current_setting('request.path')` or headers are a weak gate: PostgREST decodes URL-encoded paths, so `/rpc/admin%5Freset` or `/my%5Ftable` reach the same object while a naive regex on the raw text may not match. Prefer grants and RLS; if a hook is kept, test it locally with encoded variants (`%5F` for `_`, `%2F`, mixed case, trailing `/`) and report a bypass as **Confirmed** only when the code path is visible end to end.
```sql
-- ✅ distinct roles, PostgREST connects as an authenticator that can only switch to them
create role authenticator login noinherit;
create role web_anon nologin; grant web_anon to authenticator;
-- the backend keeps its own role; tables owned by a role that is neither of them
alter table api.items force row level security;
```
