-- Daystar Academy Lukolis: initial Supabase schema + Row Level Security.
-- Apply in the Supabase SQL Editor. Review with the school data controller before live use.
create extension if not exists pgcrypto;

create type public.school_role as enum
 ('pending','super_admin','principal','teacher','bursar','secretary','guardian','student');

create table public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 full_name text not null default '',
 email text,
 role public.school_role not null default 'pending',
 active boolean not null default true,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);

create or replace function public.current_school_role()
returns public.school_role language sql stable security definer
set search_path = public
as $$ select role from public.profiles where id = auth.uid() and active = true $$;

create or replace function public.has_school_role(allowed public.school_role[])
returns boolean language sql stable security definer
set search_path = public
as $$ select coalesce(public.current_school_role() = any(allowed), false) $$;

create or replace function public.create_profile_for_new_user()
returns trigger language plpgsql security definer
set search_path = public
as $$
begin
 insert into public.profiles(id, full_name, email, role, active)
 values(new.id, coalesce(new.raw_user_meta_data->>'full_name',''), new.email, 'pending', true)
 on conflict (id) do nothing;
 return new;
end;
$$;
drop trigger if exists on_auth_user_created_daystar on auth.users;
create trigger on_auth_user_created_daystar
 after insert on auth.users for each row execute procedure public.create_profile_for_new_user();

create table public.students (
 id uuid primary key default gen_random_uuid(),
 admission_no text not null unique,
 full_name text not null,
 grade text not null check (grade in ('Grade 1','Grade 2','Grade 3','Grade 4','Grade 5','Grade 6','Grade 7','Grade 8','Grade 9')),
 stream text,
 guardian_name text,
 guardian_phone text,
 created_by uuid references public.profiles(id) on delete set null,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
create table public.attendance (
 id uuid primary key default gen_random_uuid(),
 student_id uuid not null references public.students(id) on delete cascade,
 attendance_date date not null,
 status text not null check(status in ('Present','Absent','Late','Excused')),
 notes text,
 recorded_by uuid references public.profiles(id) on delete set null,
 created_at timestamptz not null default now(),
 unique(student_id, attendance_date)
);
create table public.assessment_results (
 id uuid primary key default gen_random_uuid(),
 student_id uuid not null references public.students(id) on delete cascade,
 subject text not null,
 term text not null check(term in ('Term 1','Term 2','Term 3')),
 academic_year integer not null check(academic_year between 2000 and 2100),
 marks numeric(5,2) not null check(marks between 0 and 100),
 teacher_comment text,
 entered_by uuid references public.profiles(id) on delete set null,
 published boolean not null default false,
 created_at timestamptz not null default now()
);
create table public.payments (
 id uuid primary key default gen_random_uuid(),
 student_id uuid not null references public.students(id) on delete cascade,
 amount_kes numeric(12,2) not null check(amount_kes > 0),
 method text not null check(method in ('Cash','M-Pesa','Bank','Other')),
 reference text not null unique,
 paid_on date not null,
 recorded_by uuid references public.profiles(id) on delete set null,
 created_at timestamptz not null default now()
);
create table public.staff (
 id uuid primary key default gen_random_uuid(),
 staff_no text not null unique,
 full_name text not null,
 job_title text not null,
 email text,
 phone text,
 created_at timestamptz not null default now()
);
create table public.announcements (
 id uuid primary key default gen_random_uuid(),
 title text not null,
 body text not null,
 published_by uuid references public.profiles(id) on delete set null,
 created_at timestamptz not null default now()
);
create table public.audit_logs (
 id bigint generated always as identity primary key,
 actor_id uuid references public.profiles(id) on delete set null,
 action text not null,
 table_name text not null,
 record_id text,
 created_at timestamptz not null default now()
);

create index students_grade_idx on public.students(grade);
create index attendance_date_idx on public.attendance(attendance_date);
create index attendance_student_idx on public.attendance(student_id);
create index results_student_year_idx on public.assessment_results(student_id, academic_year, term);
create index payments_student_date_idx on public.payments(student_id, paid_on desc);
create index announcements_created_idx on public.announcements(created_at desc);

alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.attendance enable row level security;
alter table public.assessment_results enable row level security;
alter table public.payments enable row level security;
alter table public.staff enable row level security;
alter table public.announcements enable row level security;
alter table public.audit_logs enable row level security;

-- Profile owners can read their own profile; super admins can list profiles.
create policy "profile read self or admin" on public.profiles for select to authenticated
 using (id = auth.uid() or public.has_school_role(array['super_admin']::public.school_role[]));
-- Users may only update non-privileged profile fields for themselves. Role/active changes are admin-only via trusted SQL.
create policy "profile update self" on public.profiles for update to authenticated
 using (id = auth.uid()) with check (id = auth.uid() and role = public.current_school_role() and active = true);
create policy "profile admin update" on public.profiles for update to authenticated
 using (public.has_school_role(array['super_admin']::public.school_role[]))
 with check (public.has_school_role(array['super_admin']::public.school_role[]));

create policy "students read authorized" on public.students for select to authenticated
 using (public.has_school_role(array['super_admin','principal','teacher','secretary','bursar']::public.school_role[]));
create policy "students insert authorized" on public.students for insert to authenticated
 with check (public.has_school_role(array['super_admin','principal','secretary']::public.school_role[]));
create policy "students update authorized" on public.students for update to authenticated
 using (public.has_school_role(array['super_admin','principal','secretary']::public.school_role[]))
 with check (public.has_school_role(array['super_admin','principal','secretary']::public.school_role[]));
create policy "students delete authorized" on public.students for delete to authenticated
 using (public.has_school_role(array['super_admin','principal']::public.school_role[]));

create policy "attendance read authorized" on public.attendance for select to authenticated
 using (public.has_school_role(array['super_admin','principal','teacher','secretary']::public.school_role[]));
create policy "attendance insert authorized" on public.attendance for insert to authenticated
 with check (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]));
create policy "attendance update authorized" on public.attendance for update to authenticated
 using (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]))
 with check (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]));
create policy "attendance delete admin" on public.attendance for delete to authenticated
 using (public.has_school_role(array['super_admin','principal']::public.school_role[]));

create policy "results read authorized" on public.assessment_results for select to authenticated
 using (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]) and (published or public.has_school_role(array['super_admin','principal','teacher']::public.school_role[])));
create policy "results insert authorized" on public.assessment_results for insert to authenticated
 with check (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]));
create policy "results update authorized" on public.assessment_results for update to authenticated
 using (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]))
 with check (public.has_school_role(array['super_admin','principal','teacher']::public.school_role[]));
create policy "results delete admin" on public.assessment_results for delete to authenticated
 using (public.has_school_role(array['super_admin','principal']::public.school_role[]));

create policy "payments read finance admin" on public.payments for select to authenticated
 using (public.has_school_role(array['super_admin','principal','bursar']::public.school_role[]));
create policy "payments insert finance admin" on public.payments for insert to authenticated
 with check (public.has_school_role(array['super_admin','principal','bursar']::public.school_role[]));
create policy "payments update finance admin" on public.payments for update to authenticated
 using (public.has_school_role(array['super_admin','principal','bursar']::public.school_role[]))
 with check (public.has_school_role(array['super_admin','principal','bursar']::public.school_role[]));
create policy "payments delete admin" on public.payments for delete to authenticated
 using (public.has_school_role(array['super_admin']::public.school_role[]));

create policy "staff read admin" on public.staff for select to authenticated
 using (public.has_school_role(array['super_admin','principal']::public.school_role[]));
create policy "staff insert admin" on public.staff for insert to authenticated
 with check (public.has_school_role(array['super_admin','principal']::public.school_role[]));
create policy "staff update admin" on public.staff for update to authenticated
 using (public.has_school_role(array['super_admin','principal']::public.school_role[]))
 with check (public.has_school_role(array['super_admin','principal']::public.school_role[]));
create policy "staff delete super admin" on public.staff for delete to authenticated
 using (public.has_school_role(array['super_admin']::public.school_role[]));

create policy "announcements read active" on public.announcements for select to authenticated
 using (public.current_school_role() is not null and public.current_school_role() <> 'pending');
create policy "announcements publish admin" on public.announcements for insert to authenticated
 with check (public.has_school_role(array['super_admin','principal','secretary']::public.school_role[]));
create policy "announcements update admin" on public.announcements for update to authenticated
 using (public.has_school_role(array['super_admin','principal']::public.school_role[]))
 with check (public.has_school_role(array['super_admin','principal']::public.school_role[]));
create policy "announcements delete admin" on public.announcements for delete to authenticated
 using (public.has_school_role(array['super_admin']::public.school_role[]));

create policy "audit read super admin" on public.audit_logs for select to authenticated
 using (public.has_school_role(array['super_admin']::public.school_role[]));
-- No client insert/update/delete policies for audit_logs: write via trusted backend functions only.

grant usage on schema public to authenticated;
grant select, update on public.profiles to authenticated;
grant select, insert, update, delete on public.students, public.attendance, public.assessment_results, public.payments, public.staff, public.announcements to authenticated;
grant select on public.audit_logs to authenticated;

-- IMPORTANT: create the first super administrator through the trusted SQL editor only,
-- after the user has registered and confirmed their email. Replace the email below.
-- update public.profiles set role='super_admin', active=true
-- where email = 'admin@example.com';
