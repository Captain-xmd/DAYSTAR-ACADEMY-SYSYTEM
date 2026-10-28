-- Daystar Academy Lukolis: students can READ ALL exam results, but cannot change results or publish announcements.
-- Privacy warning: this intentionally exposes every student's marks, name, class and admission number
-- to every authenticated account whose profiles.role is 'student'. Obtain school/guardian approval first.
-- Run in Supabase SQL Editor only after backing up and reviewing current policies/schema.

alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.assessment_results enable row level security;
alter table public.announcements enable row level security;

create or replace function public.daystar_current_role()
returns text language sql stable security definer set search_path = public
as $$ select role::text from public.profiles where id = auth.uid() and active = true limit 1 $$;

-- Students need names/classes to label the all-school results table. They receive SELECT only.
drop policy if exists "daystar_students_read_own_or_staff" on public.students;
drop policy if exists "daystar_students_read_all_for_results" on public.students;
create policy "daystar_students_read_all_for_results" on public.students
for select to authenticated
using (public.daystar_current_role() in ('student','super_admin','principal','secretary','teacher'));

-- All students can read every assessment result; only authorized staff can write.
drop policy if exists "daystar_results_read_own_or_staff" on public.assessment_results;
drop policy if exists "daystar_results_read_all_for_students" on public.assessment_results;
create policy "daystar_results_read_all_for_students" on public.assessment_results
for select to authenticated
using (public.daystar_current_role() in ('student','super_admin','principal','teacher'));

drop policy if exists "daystar_results_staff_insert" on public.assessment_results;
create policy "daystar_results_staff_insert" on public.assessment_results
for insert to authenticated with check (public.daystar_current_role() in ('super_admin','principal','teacher'));
drop policy if exists "daystar_results_staff_update" on public.assessment_results;
create policy "daystar_results_staff_update" on public.assessment_results
for update to authenticated using (public.daystar_current_role() in ('super_admin','principal','teacher'))
with check (public.daystar_current_role() in ('super_admin','principal','teacher'));
drop policy if exists "daystar_results_staff_delete" on public.assessment_results;
create policy "daystar_results_staff_delete" on public.assessment_results
for delete to authenticated using (public.daystar_current_role() in ('super_admin','principal','teacher'));

-- Students can read announcements only if your school wants them visible; they cannot publish/edit/delete.
drop policy if exists "daystar_announcements_read_authenticated" on public.announcements;
create policy "daystar_announcements_read_authenticated" on public.announcements
for select to authenticated using (public.daystar_current_role() in ('student','super_admin','principal','secretary','teacher','bursar'));
drop policy if exists "daystar_announcements_staff_insert" on public.announcements;
create policy "daystar_announcements_staff_insert" on public.announcements
for insert to authenticated with check (public.daystar_current_role() in ('super_admin','principal','secretary'));
drop policy if exists "daystar_announcements_staff_update" on public.announcements;
create policy "daystar_announcements_staff_update" on public.announcements
for update to authenticated using (public.daystar_current_role() in ('super_admin','principal','secretary'))
with check (public.daystar_current_role() in ('super_admin','principal','secretary'));
drop policy if exists "daystar_announcements_staff_delete" on public.announcements;
create policy "daystar_announcements_staff_delete" on public.announcements
for delete to authenticated using (public.daystar_current_role() in ('super_admin','principal','secretary'));

-- CRITICAL: PostgreSQL permissive policies combine with OR. Review pg_policies and remove/replace
-- any old policies that allow students or all authenticated users to write results/announcements,
-- or read sensitive tables more broadly than intended. This script cannot safely identify every
-- project-specific legacy policy automatically. Also ensure profiles cannot self-edit role/active.
-- This grants no INSERT/UPDATE/DELETE policy to students, but legacy permissive policies can defeat that.
