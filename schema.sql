
-- ============================================================
-- DAYSTAR ACADEMY LUKOLIS
-- PAYMENT, STUDENT RESULTS AND ANNOUNCEMENTS SECURITY POLICIES
-- ============================================================

-- ============================================================
-- 1. PAYMENT UPDATE AND DELETE PERMISSIONS
-- ============================================================

-- Authenticated users receive the required SQL privileges.
-- RLS policies below restrict the actual operations to authorized staff.

grant update (amount_kes) on public.payments to authenticated;
grant delete on public.payments to authenticated;

drop policy if exists "payments admin principal update"
on public.payments;

drop policy if exists "payments admin principal delete"
on public.payments;

create policy "payments admin principal update"
on public.payments
for update
to authenticated
using (
    exists (
        select 1
        from public.profiles p
        where p.id = auth.uid()
          and p.active is true
          and p.role in ('super_admin', 'principal')
    )
)
with check (
    exists (
        select 1
        from public.profiles p
        where p.id = auth.uid()
          and p.active is true
          and p.role in ('super_admin', 'principal')
    )
);

create policy "payments admin principal delete"
on public.payments
for delete
to authenticated
using (
    exists (
        select 1
        from public.profiles p
        where p.id = auth.uid()
          and p.active is true
          and p.role in ('super_admin', 'principal')
    )
);

-- ============================================================
-- 2. ENABLE ROW LEVEL SECURITY
-- ============================================================

alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.assessment_results enable row level security;
alter table public.announcements enable row level security;

-- ============================================================
-- 3. GET CURRENT ACTIVE USER ROLE
-- ============================================================

create or replace function public.daystar_current_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
    select role::text
    from public.profiles
    where id = auth.uid()
      and active = true
    limit 1;
$$;

-- ============================================================
-- 4. GET LOGGED-IN STUDENT ID
-- ============================================================

create or replace function public.daystar_student_id()
returns uuid
language sql
stable
security definer
set search_path = public
as $$
    select st.id
    from public.profiles p
    join public.students st
      on st.admission_no = p.admission_no
    where p.id = auth.uid()
      and p.active = true
      and p.role = 'student'
    limit 1;
$$;

-- ============================================================
-- 5. STUDENT RECORD ACCESS
-- ============================================================

-- Students can only read their own student record.
-- Staff roles retain the visibility specified below.

drop policy if exists "daystar_students_read_own_or_staff"
on public.students;

drop policy if exists "daystar_students_read_all_for_results"
on public.students;

create policy "daystar_students_read_own_or_staff"
on public.students
for select
to authenticated
using (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'secretary',
        'teacher'
    )
    or (
        public.daystar_current_role() = 'student'
        and id = public.daystar_student_id()
    )
);

-- ============================================================
-- 6. EXAMINATION RESULTS ACCESS
-- ============================================================

-- Students can only read their own examination results.
-- Super admins, principals and teachers can read all results.

drop policy if exists "daystar_results_read_own_or_staff"
on public.assessment_results;

drop policy if exists "daystar_results_read_all_for_students"
on public.assessment_results;

create policy "daystar_results_read_own_or_staff"
on public.assessment_results
for select
to authenticated
using (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'teacher'
    )
    or (
        public.daystar_current_role() = 'student'
        and student_id = public.daystar_student_id()
    )
);

-- ============================================================
-- 7. EXAMINATION RESULTS INSERT PERMISSION
-- ============================================================

drop policy if exists "daystar_results_staff_insert"
on public.assessment_results;

create policy "daystar_results_staff_insert"
on public.assessment_results
for insert
to authenticated
with check (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'teacher'
    )
);

-- ============================================================
-- 8. EXAMINATION RESULTS UPDATE PERMISSION
-- ============================================================

drop policy if exists "daystar_results_staff_update"
on public.assessment_results;

create policy "daystar_results_staff_update"
on public.assessment_results
for update
to authenticated
using (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'teacher'
    )
)
with check (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'teacher'
    )
);

-- ============================================================
-- 9. EXAMINATION RESULTS DELETE PERMISSION
-- ============================================================

drop policy if exists "daystar_results_staff_delete"
on public.assessment_results;

create policy "daystar_results_staff_delete"
on public.assessment_results
for delete
to authenticated
using (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'teacher'
    )
);

-- ============================================================
-- 10. ANNOUNCEMENTS READ PERMISSION
-- ============================================================

-- Students and authorized staff can read announcements.

drop policy if exists "daystar_announcements_read_authenticated"
on public.announcements;

create policy "daystar_announcements_read_authenticated"
on public.announcements
for select
to authenticated
using (
    public.daystar_current_role() in (
        'student',
        'super_admin',
        'principal',
        'secretary',
        'teacher',
        'bursar'
    )
);

-- ============================================================
-- 11. ANNOUNCEMENTS INSERT PERMISSION
-- ============================================================

-- Only super admins, principals and secretaries can publish.

drop policy if exists "daystar_announcements_staff_insert"
on public.announcements;

create policy "daystar_announcements_staff_insert"
on public.announcements
for insert
to authenticated
with check (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'secretary'
    )
);

-- ============================================================
-- 12. ANNOUNCEMENTS UPDATE PERMISSION
-- ============================================================

drop policy if exists "daystar_announcements_staff_update"
on public.announcements;

create policy "daystar_announcements_staff_update"
on public.announcements
for update
to authenticated
using (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'secretary'
    )
)
with check (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'secretary'
    )
);

-- ============================================================
-- 13. ANNOUNCEMENTS DELETE PERMISSION
-- ============================================================

drop policy if exists "daystar_announcements_staff_delete"
on public.announcements;

create policy "daystar_announcements_staff_delete"
on public.announcements
for delete
to authenticated
using (
    public.daystar_current_role() in (
        'super_admin',
        'principal',
        'secretary'
    )
);

-- ============================================================
-- END OF DAYSTAR SECURITY POLICY PATCH
-- ============================================================
-- DAYSTAR ACADEMY LUKOLIS
-- Student results privacy patch
-- Run in Supabase SQL Editor after backing up the database.
--
-- Result: a student can read only the student row and assessment results
-- connected to the admission_no on that student's active profiles row.
-- Staff access remains available to the roles listed below.
--
-- IMPORTANT:
-- 1. Each student profile must have role='student', active=true, and the
--    correct profiles.admission_no matching students.admission_no.
-- 2. Each students.admission_no must be unique.
-- 3. Keep RLS enabled. Do not create a broad authenticated SELECT policy.
-- 4. This patch assumes assessment_results.student_id references students.id.

create or replace function public.daystar_current_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select p.role::text
  from public.profiles p
  where p.id = auth.uid()
    and p.active is true
  limit 1;
$$;

-- A student can read only their own student record.
alter table public.students enable row level security;

drop policy if exists "daystar_students_read_all_for_results" on public.students;
drop policy if exists "daystar_students_read_own_or_staff" on public.students;

create policy "daystar_students_read_own_or_staff"
on public.students
for select
to authenticated
using (
  public.daystar_current_role() in ('super_admin', 'principal', 'secretary', 'teacher')
  or (
    public.daystar_current_role() = 'student'
    and admission_no = (
      select p.admission_no
      from public.profiles p
      where p.id = auth.uid()
        and p.active is true
    )
  )
);

-- This restrictive guard also blocks any older permissive policy that might
-- otherwise expose other students' records.
drop policy if exists daystar_student_record_scope_guard on public.students;
create policy daystar_student_record_scope_guard
on public.students
as restrictive
for select
to authenticated
using (
  public.daystar_current_role() in ('super_admin', 'principal', 'secretary', 'teacher', 'bursar')
  or (
    public.daystar_current_role() = 'student'
    and id in (
      select s.id
      from public.students s
      join public.profiles p on p.admission_no = s.admission_no
      where p.id = auth.uid()
        and p.active is true
    )
  )
);

-- A student can read only assessment results for their own students.id.
alter table public.assessment_results enable row level security;

drop policy if exists "daystar_results_read_all_for_students" on public.assessment_results;
drop policy if exists "daystar_results_read_own_or_staff" on public.assessment_results;

create policy "daystar_results_read_own_or_staff"
on public.assessment_results
for select
to authenticated
using (
  public.daystar_current_role() in ('super_admin', 'principal', 'secretary', 'teacher')
  or (
    public.daystar_current_role() = 'student'
    and student_id in (
      select s.id
      from public.students s
      join public.profiles p
        on p.admission_no = s.admission_no
      where p.id = auth.uid()
        and p.active is true
    )
  )
);

-- This restrictive guard prevents legacy broad SELECT policies from exposing
-- another student's examination results.
drop policy if exists daystar_result_record_scope_guard on public.assessment_results;
create policy daystar_result_record_scope_guard
on public.assessment_results
as restrictive
for select
to authenticated
using (
  public.daystar_current_role() in ('super_admin', 'principal', 'secretary', 'teacher')
  or (
    public.daystar_current_role() = 'student'
    and student_id in (
      select s.id
      from public.students s
      join public.profiles p on p.admission_no = s.admission_no
      where p.id = auth.uid()
        and p.active is true
    )
  )
);

-- Students must not be allowed to add, edit, or delete examination results.
-- Existing staff INSERT/UPDATE/DELETE policies remain in place.
-- Inspect any legacy policies before allowing live student access:
-- SELECT tablename, policyname, permissive, roles, cmd, qual, with_check
-- FROM pg_policies
-- WHERE schemaname = 'public'
--   AND tablename IN ('students', 'assessment_results')
-- ORDER BY tablename, policyname;
