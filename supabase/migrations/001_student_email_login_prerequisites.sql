-- Daystar Academy Lukolis: student email login prerequisites.
-- BACK UP FIRST. Review the existing schema and policies before applying.
begin;

alter table public.profiles add column if not exists admission_no text;

create unique index if not exists profiles_admission_no_unique
  on public.profiles (admission_no)
  where admission_no is not null;

-- The Edge Function expects these columns:
-- public.profiles(id UUID matching auth.users.id, full_name, email, role, active, admission_no)
-- public.students(id, admission_no, full_name, grade, guardian_name, guardian_phone, created_by)
-- If any columns are named differently, adjust the Edge Function to match your real schema.
-- Do not blindly recreate the school_role enum; it may already exist.

commit;

-- SECURITY REVIEW REQUIRED:
-- The frontend filtering results by admission number is NOT a security boundary.
-- Inspect existing RLS policies on profiles, students and assessment_results.
-- Add/adjust policies using your actual table/column names and test with a student login.
-- Example SELECT policy for students (only use if admission_no exists in both tables):
--
-- alter table public.students enable row level security;
-- create policy "student reads only linked student record"
-- on public.students for select to authenticated
-- using (
--   admission_no = (
--     select p.admission_no from public.profiles p where p.id = auth.uid()
--   )
-- );
--
-- Example results policy if assessment_results.student_id references students.id:
--
-- alter table public.assessment_results enable row level security;
-- create policy "student reads only own assessment results"
-- on public.assessment_results for select to authenticated
-- using (
--   exists (
--     select 1
--     from public.students s
--     join public.profiles p on p.admission_no = s.admission_no
--     where s.id = assessment_results.student_id
--       and p.id = auth.uid()
--       and p.role = 'student'
--       and p.active = true
--   )
-- );
--
-- Do not run the example policies if similarly broad policies already exist.
-- PostgreSQL permissive policies combine with OR, so a broad existing SELECT policy
-- can still expose records. Review/remove unsafe policies deliberately.
