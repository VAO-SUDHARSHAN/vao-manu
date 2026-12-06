-- =====================================================
-- VAO மனு மேலாண்மை - Supabase அமைப்பு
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

drop policy if exists "profiles read" on public.profiles;
create policy "profiles read" on public.profiles for select to authenticated using (true);
drop policy if exists "profiles own insert" on public.profiles;
create policy "profiles own insert" on public.profiles for insert to authenticated with check (id = auth.uid());
drop policy if exists "profiles own update" on public.profiles;
create policy "profiles own update" on public.profiles for update to authenticated using (id = auth.uid());

drop policy if exists "petitions read" on public.petitions;
create policy "petitions read" on public.petitions for select to authenticated using (true);
drop policy if exists "petitions insert" on public.petitions;
create policy "petitions insert" on public.petitions for insert to authenticated with check (true);
drop policy if exists "petitions update" on public.petitions;
create policy "petitions update" on public.petitions for update to authenticated using (true);
drop policy if exists "petitions delete vao" on public.petitions;
create policy "petitions delete vao" on public.petitions for delete to authenticated using (public.is_vao());

drop policy if exists "notes read" on public.petition_notes;
create policy "notes read" on public.petition_notes for select to authenticated using (true);
drop policy if exists "notes insert" on public.petition_notes;
create policy "notes insert" on public.petition_notes for insert to authenticated with check (author_id = auth.uid());

drop policy if exists "files read" on public.petition_files;
create policy "files read" on public.petition_files for select to authenticated using (true);
drop policy if exists "files insert" on public.petition_files;
create policy "files insert" on public.petition_files for insert to authenticated with check (true);
drop policy if exists "files delete vao" on public.petition_files;
create policy "files delete vao" on public.petition_files for delete to authenticated using (public.is_vao());

-- கோப்பு சேமிப்பு இடம் (private bucket)
insert into storage.buckets (id, name, public)
values ('petition-files', 'petition-files', false)
on conflict (id) do nothing;

drop policy if exists "petition files read" on storage.objects;
create policy "petition files read" on storage.objects for select to authenticated
  using (bucket_id = 'petition-files');
drop policy if exists "petition files upload" on storage.objects;
create policy "petition files upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'petition-files');
drop policy if exists "petition files delete vao" on storage.objects;
create policy "petition files delete vao" on storage.objects for delete to authenticated
  using (bucket_id = 'petition-files' and public.is_vao());
