create schema api;
create schema private;
create role web_anon nologin;
grant usage on schema api to web_anon;

create table api.items (id bigint primary key, name text);
grant select on api.items to web_anon;

create table api.audit (id bigint primary key, note text);
grant select on table api.audit to service_role;

create table private.tokens (id bigint primary key, value text);
create table public.legacy (id bigint primary key);

create function api.search(q text) returns setof api.items language sql stable as $$
  select * from api.items where name ilike '%' || q || '%';
$$;

create function api.purge() returns void language sql as $$ delete from api.items; $$;
revoke execute on function api.purge() from public;

create function api.reset_tokens() returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from private.tokens;
end $$;
