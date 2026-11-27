-- kaifpassword sync. Stores only the client-side encrypted vault blob.
create table if not exists public.vaults (
  id text primary key,
  blob text not null,
  rev bigint not null default 1,
  updated_at timestamptz not null default now()
);
alter table public.vaults enable row level security;
-- No policies: the table is reachable only through the two functions below,
-- and a row can be read only by someone who knows its 256-bit sync code.
revoke all on public.vaults from anon, authenticated;

create or replace function public.kp_get(p_id text)
returns table(blob text, rev bigint)
language sql security definer set search_path = public as $$
  select v.blob, v.rev from public.vaults v where v.id = p_id;
$$;

create or replace function public.kp_put(p_id text, p_blob text, p_rev bigint)
returns bigint
language plpgsql security definer set search_path = public as $$
declare r bigint;
begin
  if p_id !~ '^kp-[0-9a-f]{64}$' then raise exception 'bad id'; end if;
  if length(p_blob) > 5000000 then raise exception 'too big'; end if;
  insert into public.vaults as v (id, blob, rev) values (p_id, p_blob, 1)
  on conflict (id) do update set blob = excluded.blob, rev = v.rev + 1, updated_at = now()
    where v.rev = p_rev
  returning v.rev into r;
  return coalesce(r, -1);
end;
$$;

revoke all on function public.kp_get(text) from public;
revoke all on function public.kp_put(text, text, bigint) from public;
grant execute on function public.kp_get(text) to anon;
grant execute on function public.kp_put(text, text, bigint) to anon;
