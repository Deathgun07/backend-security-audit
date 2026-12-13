create table public.notes (id uuid primary key, owner uuid not null references auth.users, body text);
alter table public.notes enable row level security;
-- This function used to be SECURITY DEFINER and never set search_path: replaced by an invoker function.
create function public.my_notes() returns setof public.notes language sql security invoker as $$
  select * from public.notes where owner = (select auth.uid())
$$;
insert into public.notes (id, owner, body) select gen_random_uuid(), id, 'welcome' from auth.users limit 0;
-- Internal table in a schema the API does not serve: not reachable with the anon key.
create schema if not exists private;
create table private.audit_log (id bigint generated always as identity primary key, note text);
revoke all on schema private from anon, authenticated;
