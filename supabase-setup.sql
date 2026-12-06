-- =====================================================
-- ஸ்ரீ அசிஸ்டன்ட் (Work Management) - Supabase அமைப்பு
-- பழைய பதிப்பை ஏற்கெனவே Run செய்திருந்தாலும், இதை மீண்டும் Run செய்யலாம் (தரவு அழியாது)
-- Supabase Dashboard -> SQL Editor -> New query -> இதை முழுவதும் paste செய்து Run அழுத்தவும்
-- =====================================================

-- 1. பயனர் விவரம் (VAO / கிராம உதவியாளர்)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role text not null check (role in ('VAO','கிராம உதவியாளர்')),
  created_at timestamptz not null default now()
);

-- 2. மனுக்கள்
create table if not exists public.petitions (
  id bigserial primary key,
  petitioner_name text not null,
  relation text,
  relative_name text,
  address text,
  phone text,
  survey_no text,
  patta_no text,
  petition_type text not null,
  other_detail text,
  received_date date not null default current_date,
  due_date date,
  status text not null default 'நிலுவை' check (status in ('நிலுவை','முடிந்தது')),
  registered_by uuid references auth.users(id),
  registered_by_name text,
  completed_at date,
  completion_note text,
  completed_by_name text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 3. பணிக் குறிப்புகள்
create table if not exists public.petition_notes (
  id bigserial primary key,
  petition_id bigint not null references public.petitions(id) on delete cascade,
  note text not null,
  author_id uuid references auth.users(id),
  author_name text,
  created_at timestamptz not null default now()
);

-- 4. கோப்புகள்
create table if not exists public.petition_files (
  id bigserial primary key,
  petition_id bigint not null references public.petitions(id) on delete cascade,
  storage_path text not null,
  file_name text not null,
  kind text not null default 'ஆவணம்',
  uploaded_by_name text,
  created_at timestamptz not null default now()
);

create index if not exists petitions_status_due_idx on public.petitions(status, due_date);
create index if not exists notes_petition_idx on public.petition_notes(petition_id);
create index if not exists files_petition_idx on public.petition_files(petition_id);

-- பாதுகாப்பு (RLS): login செய்தவர்கள் மட்டுமே பார்க்க / எழுத முடியும்
alter table public.profiles enable row level security;
alter table public.petitions enable row level security;
alter table public.petition_notes enable row level security;
alter table public.petition_files enable row level security;

create or replace function public.is_vao() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'VAO');
$$;

-- உதவியாளர் தான் பதிவு செய்த மனுவா என்று பார்க்க
create or replace function public.owns_petition(pid bigint) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.petitions where id = pid and registered_by = auth.uid());
$$;
create or replace function public.owns_petition_path(objname text) returns boolean
language sql stable security definer set search_path = public as $$
  select case when split_part(objname, '/', 1) ~ '^[0-9]+$'
              then public.owns_petition(split_part(objname, '/', 1)::bigint) else false end;
$$;

-- ஒரே ஒரு VAO கணக்கு மட்டும் (முதலில் VAO login செய்ய வேண்டும்)
create or replace function public.guard_profile_role() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.role = 'VAO' and exists (select 1 from public.profiles where role = 'VAO' and id <> new.id) then
    raise exception 'VAO கணக்கு ஏற்கெனவே உள்ளது. கிராம உதவியாளர் என்பதைத் தேர்வு செய்யவும்';
  end if;
  return new;
end $$;
drop trigger if exists guard_profile_role on public.profiles;
create trigger guard_profile_role before insert or update on public.profiles
  for each row execute function public.guard_profile_role();

drop policy if exists "profiles read" on public.profiles;
create policy "profiles read" on public.profiles for select to authenticated using (true);
drop policy if exists "profiles own insert" on public.profiles;
create policy "profiles own insert" on public.profiles for insert to authenticated with check (id = auth.uid());
drop policy if exists "profiles own update" on public.profiles;

-- மனுக்கள்: VAO எல்லாம் செய்யலாம்; உதவியாளர் பதிவு செய்து, தான் பதிவு செய்ததை மட்டும் பார்க்கலாம்
drop policy if exists "petitions read" on public.petitions;
create policy "petitions read" on public.petitions for select to authenticated
  using (public.is_vao() or registered_by = auth.uid());
drop policy if exists "petitions insert" on public.petitions;
create policy "petitions insert" on public.petitions for insert to authenticated
  with check (registered_by = auth.uid() and (public.is_vao() or (status = 'நிலுவை' and completed_at is null)));
drop policy if exists "petitions update" on public.petitions;
create policy "petitions update" on public.petitions for update to authenticated
  using (public.is_vao()) with check (public.is_vao());
drop policy if exists "petitions delete vao" on public.petitions;
create policy "petitions delete vao" on public.petitions for delete to authenticated using (public.is_vao());

-- பணிக் குறிப்புகள்: VAO மட்டும்
drop policy if exists "notes read" on public.petition_notes;
create policy "notes read" on public.petition_notes for select to authenticated using (public.is_vao());
drop policy if exists "notes insert" on public.petition_notes;
create policy "notes insert" on public.petition_notes for insert to authenticated
  with check (public.is_vao() and author_id = auth.uid());

-- கோப்புகள்: VAO எல்லாம்; உதவியாளர் தான் பதிவு செய்த மனுவுக்கு மட்டும்
drop policy if exists "files read" on public.petition_files;
create policy "files read" on public.petition_files for select to authenticated
  using (public.is_vao() or public.owns_petition(petition_id));
drop policy if exists "files insert" on public.petition_files;
create policy "files insert" on public.petition_files for insert to authenticated
  with check (public.is_vao() or public.owns_petition(petition_id));
drop policy if exists "files delete vao" on public.petition_files;
create policy "files delete vao" on public.petition_files for delete to authenticated using (public.is_vao());

-- கோப்பு சேமிப்பு இடம் (private bucket)
insert into storage.buckets (id, name, public)
values ('petition-files', 'petition-files', false)
on conflict (id) do nothing;

drop policy if exists "petition files read" on storage.objects;
create policy "petition files read" on storage.objects for select to authenticated
  using (bucket_id = 'petition-files' and (public.is_vao() or public.owns_petition_path(name)));
drop policy if exists "petition files upload" on storage.objects;
create policy "petition files upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'petition-files' and (public.is_vao() or public.owns_petition_path(name)));
drop policy if exists "petition files delete vao" on storage.objects;
create policy "petition files delete vao" on storage.objects for delete to authenticated
  using (bucket_id = 'petition-files' and public.is_vao());
