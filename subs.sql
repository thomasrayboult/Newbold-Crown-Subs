-- Newbold Crown Subs Tracker: secure login and payment permissions
-- Run this complete script in Supabase SQL Editor.
create table if not exists public.subs_state (
 id bigint primary key check (id = 1),
 data jsonb not null,
 updated_at timestamptz not null default now()
);
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 username text not null unique,
 player_name text not null,
 role text not null default 'player' check (role in ('player','treasurer')),
 approved boolean not null default false,
 created_at timestamptz not null default now()
);
create table if not exists public.payment_requests (
 id bigint generated always as identity primary key,
 user_id uuid not null references auth.users(id) on delete cascade,
 week_commencing date not null,
 status text not null default 'pending' check (status in ('pending','reviewed')),
 created_at timestamptz not null default now(),
 unique(user_id,week_commencing)
);
create table if not exists public.treasurer_setup (
 id boolean primary key default true check(id),
 code_hash bytea not null,
 used boolean not null default false
);
alter table public.treasurer_setup enable row level security;
revoke all on public.treasurer_setup from anon, authenticated;

create or replace function public.is_treasurer()
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.profiles where id=auth.uid() and role='treasurer' and approved=true) $$;

create or replace function public.handle_new_subs_user()
returns trigger language plpgsql security definer set search_path=public
as $$
declare u text; n text;
begin
 u := lower(coalesce(new.raw_user_meta_data->>'username',''));
 n := case u
 when 'owen.batchelor' then 'Owen Batchelor'
 when 'perri.mccullough' then 'Perri McCullough'
 when 'thomas.batchelor' then 'Thomas Batchelor'
 when 'ryan.tune' then 'Ryan Tune'
 when 'thomas.boult' then 'Thomas Boult'
 when 'aaron.winfield' then 'Aaron Winfield'
 when 'elliott.bullock' then 'Elliott Bullock'
 when 'jay.ryan' then 'Jay Ryan'
 when 'bob.murray' then 'Bob Murray'
 when 'hayden.judd' then 'Hayden Judd'
 when 'lewis.cleary' then 'Lewis Cleary'
 when 'oscar.wiseman' then 'Oscar Wiseman'
 when 'jacob.dickens' then 'Jacob Dickens'
 when 'caolan.monsell' then 'Caolan Monsell'
 when 'kyle.gerrard' then 'Kyle Gerrard'
 when 'beniah.terrill' then 'Beniah Terrill'
 when 'louis.gerrard' then 'Louis Gerrard'
 when 'nathaniel.scott' then 'Nathaniel Scott'
 when 'ben.hicks' then 'Ben Hicks'
 when 'deven.mcbean' then 'Deven McBean'
 when 'samuel.linden' then 'Samuel Linden'
 when 'pierce.ryan' then 'Pierce Ryan'
 when 'bailey.mitchell' then 'Bailey Mitchell'
 when 'jerry.williams' then 'Jerry Williams'
 when 'declan.murray' then 'Declan Murray'
 when 'robert.murray' then 'Robert Murray'
 when 'ellis.smith' then 'Ellis Smith'
 when 'ellis.klaus' then 'Ellis Klaus'
 else null end;
 if n is null then raise exception 'Username is not on the Newbold Crown player list'; end if;
 insert into public.profiles(id,username,player_name) values(new.id,u,n);
 return new;
end $$;
drop trigger if exists on_auth_user_created_subs on auth.users;
create trigger on_auth_user_created_subs after insert on auth.users for each row execute procedure public.handle_new_subs_user();

create or replace function public.claim_treasurer(p_code text)
returns void language plpgsql security definer set search_path=public,extensions
as $$
declare me public.profiles%rowtype; s public.treasurer_setup%rowtype;
begin
 select * into me from public.profiles where id=auth.uid() for update;
 if not found or me.username <> 'beniah.terrill' then raise exception 'Only the Beniah Terrill account can claim treasurer access'; end if;
 select * into s from public.treasurer_setup where id=true for update;
 if not found or s.used or s.code_hash <> extensions.digest(p_code,'sha256') then raise exception 'Setup code is invalid or has already been used'; end if;
 update public.treasurer_setup set used=true where id=true;
 update public.profiles set role='treasurer',approved=true where id=auth.uid();
end $$;
revoke all on function public.claim_treasurer(text) from public;
grant execute on function public.claim_treasurer(text) to authenticated;

create or replace function public.my_payment_summary(p_week text)
returns table(role text,training boolean,paid boolean,amount_due numeric,request_pending boolean)
language plpgsql stable security definer set search_path=public
as $$
declare me public.profiles%rowtype; v jsonb; r jsonb;
begin
 select * into me from public.profiles where id=auth.uid();
 if not found or me.role <> 'player' or not me.approved then raise exception 'Account is not approved'; end if;
 select data into v from public.subs_state where id=1;
 r := coalesce(v->'weeks'->p_week->me.player_name,'{}'::jsonb);
 return query select coalesce(r->>'role','none'),coalesce((r->>'training')::boolean,false),coalesce((r->>'paid')::boolean,false),
 (case when r->>'role'='starter' then 5 when r->>'role'='sub' then 3 else 0 end + case when coalesce((r->>'training')::boolean,false) then 4 else 0 end)::numeric,
 exists(select 1 from public.payment_requests q where q.user_id=auth.uid() and q.week_commencing=p_week::date and q.status='pending');
end $$;
revoke all on function public.my_payment_summary(text) from public;
grant execute on function public.my_payment_summary(text) to authenticated;

alter table public.profiles enable row level security;
alter table public.payment_requests enable row level security;
alter table public.subs_state enable row level security;
drop policy if exists "profiles own or treasurer read" on public.profiles;
create policy "profiles own or treasurer read" on public.profiles for select to authenticated using (id=auth.uid() or public.is_treasurer());
drop policy if exists "treasurer approve profiles" on public.profiles;
create policy "treasurer approve profiles" on public.profiles for update to authenticated using(public.is_treasurer()) with check(public.is_treasurer());
drop policy if exists "players submit own payment request" on public.payment_requests;
create policy "players submit own payment request" on public.payment_requests for insert to authenticated with check(user_id=auth.uid() and exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='player' and p.approved));
drop policy if exists "own requests or treasurer read" on public.payment_requests;
create policy "own requests or treasurer read" on public.payment_requests for select to authenticated using(user_id=auth.uid() or public.is_treasurer());
drop policy if exists "treasurer review requests" on public.payment_requests;
create policy "treasurer review requests" on public.payment_requests for update to authenticated using(public.is_treasurer()) with check(public.is_treasurer());

drop policy if exists "Public can read subs state" on public.subs_state;
drop policy if exists "Public can create subs state" on public.subs_state;
drop policy if exists "Public can update subs state" on public.subs_state;
drop policy if exists "Treasurer can read subs state" on public.subs_state;
create policy "Treasurer can read subs state" on public.subs_state for select to authenticated using(public.is_treasurer());
drop policy if exists "Treasurer can insert subs state" on public.subs_state;
create policy "Treasurer can insert subs state" on public.subs_state for insert to authenticated with check(public.is_treasurer());
drop policy if exists "Treasurer can update subs state" on public.subs_state;
create policy "Treasurer can update subs state" on public.subs_state for update to authenticated using(public.is_treasurer()) with check(public.is_treasurer());
grant select,insert,update on public.profiles,public.payment_requests,public.subs_state to authenticated;
revoke all on public.subs_state from anon;
revoke all on public.payment_requests from anon;
revoke all on public.profiles from anon;

-- Keep live updates enabled where Supabase Realtime is available.
do $$
begin
 if not exists (select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='subs_state') then
  alter publication supabase_realtime add table public.subs_state;
 end if;
end $$;
