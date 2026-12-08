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

-- ===== புதுப்பிப்பு 5: கிராமம், மனு கொடுத்த இடம், நாள்காட்டி, என் கோப்புகள் =====
alter table public.petitions add column if not exists village text;
alter table public.petitions add column if not exists source text;
alter table public.petitions add column if not exists source_detail text;
alter table public.petitions add column if not exists submitted_date date;

-- நாள்காட்டி: ஒவ்வொருவரும் தம் பணிகளை; VAO எல்லோருடையதையும் பார்க்கலாம்
create table if not exists public.calendar_events (
  id bigserial primary key,
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  owner_name text,
  kind text not null default 'பணி',
  title text not null,
  event_date date not null,
  event_time time,
  person_name text,
  person_phone text,
  petition_id bigint references public.petitions(id) on delete set null,
  remind_minutes int,
  note text,
  done boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists events_date_idx on public.calendar_events(event_date);
alter table public.calendar_events enable row level security;
drop policy if exists "events read" on public.calendar_events;
create policy "events read" on public.calendar_events for select to authenticated
  using (owner_id = auth.uid() or public.is_vao());
drop policy if exists "events insert" on public.calendar_events;
create policy "events insert" on public.calendar_events for insert to authenticated
  with check (owner_id = auth.uid());
drop policy if exists "events update" on public.calendar_events;
create policy "events update" on public.calendar_events for update to authenticated
  using (owner_id = auth.uid() or public.is_vao()) with check (owner_id = auth.uid() or public.is_vao());
drop policy if exists "events delete" on public.calendar_events;
create policy "events delete" on public.calendar_events for delete to authenticated
  using (owner_id = auth.uid() or public.is_vao());

-- என் கோப்புகள்: VAO மட்டும்
create table if not exists public.vao_documents (
  id bigserial primary key,
  storage_path text not null,
  file_name text not null,
  title text,
  category text not null default 'மற்றவை',
  note text,
  size_bytes bigint,
  uploaded_by uuid default auth.uid() references auth.users(id),
  created_at timestamptz not null default now()
);
alter table public.vao_documents enable row level security;
drop policy if exists "docs vao all" on public.vao_documents;
create policy "docs vao all" on public.vao_documents for all to authenticated
  using (public.is_vao()) with check (public.is_vao());

insert into storage.buckets (id, name, public)
values ('vao-docs', 'vao-docs', false)
on conflict (id) do nothing;
drop policy if exists "vao docs read" on storage.objects;
create policy "vao docs read" on storage.objects for select to authenticated
  using (bucket_id = 'vao-docs' and public.is_vao());
drop policy if exists "vao docs upload" on storage.objects;
create policy "vao docs upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'vao-docs' and public.is_vao());
drop policy if exists "vao docs delete" on storage.objects;
create policy "vao docs delete" on storage.objects for delete to authenticated
  using (bucket_id = 'vao-docs' and public.is_vao());

-- ===== v1.6: மனு எண் / ஆண்டு, உதவியாளர் குறிப்புகள், கோப்பு folder-கள் =====

-- மனு எண்: ஒவ்வொரு ஆண்டும் 1 முதல் (நம்மிடம் வந்த தேதியின் ஆண்டு). நீக்கிய எண் மீண்டும் வழங்கப்படாது.
alter table public.petitions add column if not exists petition_no int;
alter table public.petitions add column if not exists petition_year int;
create table if not exists public.petition_counters (year int primary key, last_no int not null default 0);
alter table public.petition_counters enable row level security;
revoke all on public.petition_counters from anon, authenticated;

create or replace function public.assign_petition_no() returns trigger
language plpgsql security definer set search_path = public as $$
declare y int; n int;
begin
  if tg_op = 'UPDATE' then new.petition_no := old.petition_no; new.petition_year := old.petition_year; return new; end if;
  y := extract(year from coalesce(new.received_date, current_date))::int;
  insert into public.petition_counters as c (year, last_no) values (y, 1)
    on conflict (year) do update set last_no = c.last_no + 1
    returning last_no into n;
  new.petition_year := y; new.petition_no := n;
  return new;
end $$;
drop trigger if exists trg_petition_no on public.petitions;
create trigger trg_petition_no before insert or update of petition_no, petition_year on public.petitions
  for each row execute function public.assign_petition_no();

-- ஏற்கெனவே உள்ள மனுக்களுக்கு (இருந்தால்) எண் வழங்கு
do $$ declare r record; y int; n int; begin
  for r in select id, received_date from public.petitions where petition_no is null order by received_date nulls last, id loop
    y := extract(year from coalesce(r.received_date, current_date))::int;
    insert into public.petition_counters as c (year, last_no) values (y, 1)
      on conflict (year) do update set last_no = c.last_no + 1 returning last_no into n;
    alter table public.petitions disable trigger trg_petition_no;
    update public.petitions set petition_no = n, petition_year = y where id = r.id;
    alter table public.petitions enable trigger trg_petition_no;
  end loop;
end $$;
create unique index if not exists petitions_year_no on public.petitions (petition_year, petition_no);

-- உதவியாளர்: தான் பதிவு செய்த மனுவின் குறிப்புகளைப் பார்க்கவும் எழுதவும் முடியும்
drop policy if exists "notes read" on public.petition_notes;
create policy "notes read" on public.petition_notes for select to authenticated
  using (public.is_vao() or public.owns_petition(petition_id));
drop policy if exists "notes insert" on public.petition_notes;
create policy "notes insert" on public.petition_notes for insert to authenticated
  with check (author_id = auth.uid() and (public.is_vao() or public.owns_petition(petition_id)));

-- என் கோப்புகள்: VAO உருவாக்கும் folder-கள் (உள்ளே folder-ம் உருவாக்கலாம்)
create table if not exists public.vao_folders (
  id bigserial primary key,
  name text not null check (length(trim(name)) between 1 and 60),
  parent_id bigint references public.vao_folders(id) on delete restrict,
  created_at timestamptz not null default now()
);
alter table public.vao_folders enable row level security;
drop policy if exists "folders vao all" on public.vao_folders;
create policy "folders vao all" on public.vao_folders for all to authenticated
  using (public.is_vao()) with check (public.is_vao());
grant select, insert, update, delete on public.vao_folders to authenticated;
grant usage, select on sequence public.vao_folders_id_seq to authenticated;
alter table public.vao_documents add column if not exists folder_id bigint references public.vao_folders(id) on delete restrict;

-- பணி வகை 'மற்றவை' விவரம்
alter table public.calendar_events add column if not exists kind_detail text;

-- ===== v1.7: கிராமவாரி மனு எண் (1/2026/SDR, 1/2026/MYR) =====
alter table public.petitions add column if not exists petition_vcode text;
alter table public.petition_counters add column if not exists vcode text not null default '';
alter table public.petition_counters drop constraint if exists petition_counters_pkey;
alter table public.petition_counters add primary key (year, vcode);
drop index if exists public.petitions_year_no;

create or replace function public.village_code(v text) returns text language sql immutable as $$
  select case when v like '76%' then 'SDR' when v like '75%' then 'MYR' else 'GEN' end $$;

create or replace function public.assign_petition_no() returns trigger
language plpgsql security definer set search_path = public as $$
declare y int; n int; c text;
begin
  if tg_op = 'UPDATE' then
    new.petition_no := old.petition_no; new.petition_year := old.petition_year; new.petition_vcode := old.petition_vcode; return new;
  end if;
  y := extract(year from coalesce(new.received_date, current_date))::int;
  c := public.village_code(new.village);
  insert into public.petition_counters as pc (year, vcode, last_no) values (y, c, 1)
    on conflict (year, vcode) do update set last_no = pc.last_no + 1
    returning last_no into n;
  new.petition_year := y; new.petition_no := n; new.petition_vcode := c;
  return new;
end $$;
drop trigger if exists trg_petition_no on public.petitions;
create trigger trg_petition_no before insert or update of petition_no, petition_year, petition_vcode on public.petitions
  for each row execute function public.assign_petition_no();
create unique index if not exists petitions_year_vcode_no on public.petitions (petition_year, petition_vcode, petition_no);

-- ===== v1.10: நாள் இல்லாத பணிகள், தள்ளிவைப்பு எண்ணிக்கை =====
alter table public.calendar_events alter column event_date drop not null;
alter table public.calendar_events add column if not exists moved_count int not null default 0;

-- ===== v1.10: "நீக்கியவை" (30 நாள் மீட்பு) =====
alter table public.petitions add column if not exists deleted_at timestamptz;
alter table public.petitions add column if not exists deleted_by_name text;
drop policy if exists "petitions read" on public.petitions;
create policy "petitions read" on public.petitions for select to authenticated
  using (public.is_vao() or (registered_by = auth.uid() and deleted_at is null));
