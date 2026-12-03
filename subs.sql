create table if not exists public.subs_state (
  id bigint primary key check (id = 1),
  data jsonb not null,
  updated_at timestamptz not null default now()
);
alter table public.subs_state enable row level security;
grant select, insert, update on public.subs_state to anon, authenticated;
drop policy if exists "Public can read subs state" on public.subs_state;
create policy "Public can read subs state" on public.subs_state for select to anon, authenticated using (true);
drop policy if exists "Public can create subs state" on public.subs_state;
create policy "Public can create subs state" on public.subs_state for insert to anon, authenticated with check (id = 1);
drop policy if exists "Public can update subs state" on public.subs_state;
create policy "Public can update subs state" on public.subs_state for update to anon, authenticated using (id = 1) with check (id = 1);
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'subs_state'
  ) then
    alter publication supabase_realtime add table public.subs_state;
  end if;
end $$;
