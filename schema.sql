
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
