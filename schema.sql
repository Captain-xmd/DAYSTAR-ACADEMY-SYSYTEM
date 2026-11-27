grant update (amount_kes) on public.payments to authenticated;
grant delete on public.payments to authenticated;

drop policy if exists "payments admin principal update" on public.payments;
drop policy if exists "payments admin principal delete" on public.payments;

create policy "payments admin principal update" on public.payments
for update to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.active is true
      and p.role in ('super_admin', 'principal')
  )
)
with check (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.active is true
      and p.role in ('super_admin', 'principal')
  )
);

create policy "payments admin principal delete" on public.payments
for delete to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.active is true
      and p.role in ('super_admin', 'principal')
  )
);



==============================================================================
-- SECTION: All-student exam results access policies
-- SOURCE: Daystar_Student_Results_All_Students_RLS.sql
==============================================================================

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

-- REVISED: a student must see ONLY their own record and their own results, not the
-- whole school. daystar_student_id() resolves the logged-in student's own students.id
-- by matching their profile's admission_no. security definer so it can look this up
-- for the caller regardless of the caller's own row-level permissions on these tables.
create or replace function public.daystar_student_id()
returns uuid language sql stable security definer set search_path = public
as $$
  select st.id
  from public.profiles p
  join public.students st on st.admission_no = p.admission_no
  where p.id = auth.uid() and p.active = true and p.role = 'student'
  limit 1
$$;

-- Students table: a student reads only their own row; staff keep full visibility.
drop policy if exists "daystar_students_read_own_or_staff" on public.students;
drop policy if exists "daystar_students_read_all_for_results" on public.students;
create policy "daystar_students_read_own_or_staff" on public.students
for select to authenticated
using (
  public.daystar_current_role() in ('super_admin','principal','secretary','teacher')
  or (public.daystar_current_role() = 'student' and id = public.daystar_student_id())
);

-- Assessment results: a student reads only their own results; staff keep full visibility.
drop policy if exists "daystar_results_read_own_or_staff" on public.assessment_results;
drop policy if exists "daystar_results_read_all_for_students" on public.assessment_results;
create policy "daystar_results_read_own_or_staff" on public.assessment_results
for select to authenticated
using (
  public.daystar_current_role() in ('super_admin','principal','teacher')
  or (public.daystar_current_role() = 'student' and student_id = public.daystar_student_id())
);
-- NOTE: this file only ever held patches for the 'student' role on these two tables —
-- there is no 'parent' policy here, so parent access is untouched by this change. If you
-- also want parents restricted to their own linked child only, that lives in whatever
-- policy currently lets the parent dashboard read students/assessment_results, which
-- isn't in this file; review it separately in the Supabase dashboard.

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