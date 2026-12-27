-- Study with fatemzhra: Supabase SQL setup
-- Run this entire file in Supabase -> SQL Editor -> New query.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  instagram text,
  created_at timestamptz not null default now()
);
create table if not exists public.study_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  minutes integer not null check (minutes > 0 and minutes <= 600),
  created_at timestamptz not null default now()
);
create table if not exists public.rooms (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  invite_code text unique not null,
  created_by uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.room_members (
  room_id uuid references public.rooms(id) on delete cascade,
  user_id uuid references public.profiles(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key(room_id,user_id)
);
create table if not exists public.private_notes (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  message text not null check (char_length(message) <= 1000),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.study_sessions enable row level security;
alter table public.rooms enable row level security;
alter table public.room_members enable row level security;
alter table public.private_notes enable row level security;

-- Profiles: signed-in members can view usernames; only owners edit their own profile.
create policy "profiles visible to signed-in members" on public.profiles for select to authenticated using (true);
create policy "users create own profile" on public.profiles for insert to authenticated with check (auth.uid() = id);
create policy "users update own profile" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);

-- Automatically create a profile after signup. Username is editable later.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles(id, username)
  values (new.id, coalesce(nullif(new.raw_user_meta_data->>'username',''), split_part(new.email,'@',1)))
  on conflict (id) do nothing;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

-- Study sessions: each member records and reads their own sessions.
create policy "read own sessions" on public.study_sessions for select to authenticated using (auth.uid() = user_id);
create policy "insert own sessions" on public.study_sessions for insert to authenticated with check (auth.uid() = user_id);

-- Leaderboard requires members to read aggregate source sessions.
-- This policy exposes session durations/timestamps to signed-in members, not private messages.
drop policy if exists "members can view sessions for leaderboard" on public.study_sessions;
create policy "members can view sessions for leaderboard" on public.study_sessions for select to authenticated using (true);

-- Rooms: signed-in members can see rooms and join by invite code; creators own room creation.
create policy "members can view rooms" on public.rooms for select to authenticated using (true);
create policy "members create rooms" on public.rooms for insert to authenticated with check (auth.uid() = created_by);
create policy "room creators update rooms" on public.rooms for update to authenticated using (auth.uid() = created_by) with check (auth.uid() = created_by);
create policy "members can view room membership" on public.room_members for select to authenticated using (true);
create policy "members join rooms as self" on public.room_members for insert to authenticated with check (auth.uid() = user_id);
create policy "members leave own rooms" on public.room_members for delete to authenticated using (auth.uid() = user_id);

-- Private notes: sender can send; only recipient can read. Sender cannot read recipient's inbox.
create policy "send private note" on public.private_notes for insert to authenticated with check (auth.uid() = sender_id);
create policy "recipient reads own notes" on public.private_notes for select to authenticated using (auth.uid() = recipient_id);
