-- =====================================================================
-- SentinelGuard — Skema Database Supabase (PostgreSQL + RLS + Realtime)
-- Aman dijalankan ulang (idempotent) di Supabase Dashboard -> SQL Editor
-- =====================================================================

-- 1. Tabel Profil Pengguna & Hak Akses (terhubung ke auth.users Google SSO)
create table if not exists public.user_profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null unique,
  full_name text,
  avatar_url text,
  role text not null default 'viewer' check (role in ('admin', 'analyst', 'viewer')),
  provider text not null default 'google',
  is_active boolean not null default true,
  last_login_at timestamptz default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 2. Tabel Rule-Base Pendeteksi Malware
create table if not exists public.detection_rules (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  name text not null,
  description text,
  category text not null check (category in ('signature', 'script', 'heuristic', 'file_metadata', 'url_phishing')),
  condition_type text not null check (condition_type in ('regex', 'contains', 'extension', 'double_extension', 'entropy_gt', 'hash_match', 'magic_mismatch', 'file_size_gt')),
  pattern text not null,
  severity text not null check (severity in ('low', 'medium', 'high', 'critical')),
  weight integer not null default 25 check (weight >= 1 and weight <= 100),
  action text not null default 'alert' check (action in ('log', 'alert', 'quarantine', 'block')),
  enabled boolean not null default true,
  is_system boolean not null default false,
  created_by uuid references public.user_profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 3. Tabel Riwayat Pemindaian Malware
create table if not exists public.scan_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users (id) on delete set null,
  user_name text,
  user_email text,
  user_role text,
  target_type text not null check (target_type in ('file', 'payload', 'url')),
  target_name text not null,
  file_size bigint default 0,
  sha256 text,
  entropy numeric(5, 2) default 0,
  risk_score integer not null default 0,
  verdict text not null check (verdict in ('clean', 'suspicious', 'malicious', 'critical')),
  recommended_action text not null,
  matched_rules jsonb not null default '[]'::jsonb,
  rules_evaluated integer default 0,
  duration_ms integer default 0,
  scanned_at timestamptz not null default now()
);

-- Tambah kolom baru secara aman jika tabel scan_logs sudah dibuat sebelumnya
alter table public.scan_logs add column if not exists user_name text;
alter table public.scan_logs add column if not exists user_role text;
alter table public.scan_logs add column if not exists rules_evaluated integer default 0;
alter table public.scan_logs add column if not exists duration_ms integer default 0;

-- Pastikan FK scan_logs.user_id mengarah ke auth.users agar tidak gagal bila profil belum sinkron
alter table public.scan_logs drop constraint if exists scan_logs_user_id_fkey;
alter table public.scan_logs
  add constraint scan_logs_user_id_fkey
  foreign key (user_id) references auth.users (id) on delete set null;

create index if not exists idx_scan_logs_scanned_at on public.scan_logs (scanned_at desc);
create index if not exists idx_scan_logs_user_id on public.scan_logs (user_id);

-- 4. Tabel Audit Log Aktivitas
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references auth.users (id) on delete set null,
  actor_email text,
  actor_role text,
  action text not null,
  resource text not null,
  details text,
  created_at timestamptz not null default now()
);

alter table public.audit_logs drop constraint if exists audit_logs_actor_id_fkey;
alter table public.audit_logs
  add constraint audit_logs_actor_id_fkey
  foreign key (actor_id) references auth.users (id) on delete set null;

-- =====================================================================
-- Trigger Otomatis saat Login Google SSO Pertama Kali
-- Pengguna pertama otomatis menjadi 'admin', pengguna berikutnya 'viewer'
-- =====================================================================
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  user_count integer;
  assigned_role text;
begin
  select count(*) into user_count from public.user_profiles;
  if user_count = 0 then
    assigned_role := 'admin';
  else
    assigned_role := 'viewer';
  end if;

  insert into public.user_profiles (id, email, full_name, avatar_url, role, provider, last_login_at)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name', split_part(new.email, '@', 1)),
    coalesce(new.raw_user_meta_data ->> 'avatar_url', new.raw_user_meta_data ->> 'picture'),
    assigned_role,
    coalesce(new.raw_app_meta_data ->> 'provider', 'google'),
    now()
  )
  on conflict (id) do update
  set
    full_name = excluded.full_name,
    avatar_url = excluded.avatar_url,
    last_login_at = now(),
    updated_at = now();

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- =====================================================================
-- Helper Fungsi Cek Role untuk Row Level Security (RLS)
-- =====================================================================
create or replace function public.get_my_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select role from public.user_profiles where id = auth.uid();
$$;

-- Aktifkan RLS
alter table public.user_profiles enable row level security;
alter table public.detection_rules enable row level security;
alter table public.scan_logs enable row level security;
alter table public.audit_logs enable row level security;

-- Policy user_profiles
drop policy if exists "Users can view own profile or admin views all" on public.user_profiles;
create policy "Users can view own profile or admin views all"
  on public.user_profiles for select
  using (auth.uid() = id or public.get_my_role() in ('admin', 'analyst'));

drop policy if exists "Users can insert own profile" on public.user_profiles;
create policy "Users can insert own profile"
  on public.user_profiles for insert
  with check (auth.uid() = id);

drop policy if exists "Admin can update user roles and status" on public.user_profiles;
create policy "Admin can update user roles and status"
  on public.user_profiles for update
  using (public.get_my_role() = 'admin');

-- Policy detection_rules
drop policy if exists "Authenticated users can read rules" on public.detection_rules;
create policy "Authenticated users can read rules"
  on public.detection_rules for select
  using (auth.role() = 'authenticated');

drop policy if exists "Admin and Analyst can insert rules" on public.detection_rules;
create policy "Admin and Analyst can insert rules"
  on public.detection_rules for insert
  with check (public.get_my_role() in ('admin', 'analyst'));

drop policy if exists "Admin and Analyst can update rules" on public.detection_rules;
create policy "Admin and Analyst can update rules"
  on public.detection_rules for update
  using (public.get_my_role() in ('admin', 'analyst'));

drop policy if exists "Only Admin can delete rules" on public.detection_rules;
create policy "Only Admin can delete rules"
  on public.detection_rules for delete
  using (public.get_my_role() = 'admin');

-- Policy scan_logs (Admin & Security Analyst melihat SEMUA riwayat scan pengguna lain)
drop policy if exists "Users view own scans, Admin/Analyst view all" on public.scan_logs;
create policy "Users view own scans, Admin/Analyst view all"
  on public.scan_logs for select
  using (auth.uid() = user_id or public.get_my_role() in ('admin', 'analyst'));

drop policy if exists "Authenticated users can insert scan logs" on public.scan_logs;
create policy "Authenticated users can insert scan logs"
  on public.scan_logs for insert
  with check (auth.uid() = user_id);

drop policy if exists "Only Admin can delete scan logs" on public.scan_logs;
create policy "Only Admin can delete scan logs"
  on public.scan_logs for delete
  using (public.get_my_role() = 'admin');

-- Policy audit_logs
drop policy if exists "Admin and Analyst can view audit logs" on public.audit_logs;
create policy "Admin and Analyst can view audit logs"
  on public.audit_logs for select
  using (public.get_my_role() in ('admin', 'analyst'));

drop policy if exists "Authenticated users can insert audit logs" on public.audit_logs;
create policy "Authenticated users can insert audit logs"
  on public.audit_logs for insert
  with check (auth.role() = 'authenticated');

-- Aktifkan Supabase Realtime untuk tabel scan_logs agar riwayat muncul otomatis
do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'scan_logs'
  ) then
    alter publication supabase_realtime add table public.scan_logs;
  end if;
exception
  when others then
    null;
end $$;
