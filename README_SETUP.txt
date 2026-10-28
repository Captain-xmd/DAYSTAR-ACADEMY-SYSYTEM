DAYSTAR ACADEMY LUKOLIS — STUDENT EMAIL LOGIN SETUP
====================================================

WHAT THIS PACKAGE DOES
- Provides the corrected create-student-account Supabase Edge Function.
- Uses the exact email entered by Super Admin for the student's Supabase login.
- Includes a small migration prerequisite and a deployment checklist.

IMPORTANT SECURITY
- A Supabase secret/service-role key was included in code shared in the chat.
  If it was a real key, rotate it in Supabase now.
- Never place SUPABASE_SERVICE_ROLE_KEY in index.html or any browser JavaScript.
- The publishable key may be used in the browser, but RLS must protect every table.
- This package has not been run against your live database. Confirm schema names before production.

1. CHECK YOUR TABLES
The function expects:
public.profiles: id, full_name, email, role, active, admission_no
public.students: id, admission_no, full_name, grade, guardian_name, guardian_phone, created_by

The role value must accept 'student'; the admin profile must have role='super_admin' and active=true.
If your column names differ, change the function before deploying.

2. RUN THE MIGRATION PREREQUISITE
- Open Supabase Dashboard > SQL Editor > New query.
- Open supabase/migrations/001_student_email_login_prerequisites.sql.
- Review it, then run it.
It only adds profiles.admission_no if missing and creates a unique partial index.

3. ROTATE AND SET FUNCTION SECRETS
- In Supabase Dashboard, rotate/revoke the exposed service-role/secret key if it was real.
- Set Edge Function secrets named exactly:
  SUPABASE_URL = https://ydoowtjkyicplzgzqwlb.supabase.co
  SUPABASE_SERVICE_ROLE_KEY = the newly rotated server-side service-role key
- The value goes in Supabase secrets, not in source code or HTML.

4. DEPLOY FUNCTION
Copy this file:
supabase/functions/create-student-account/index.ts
to your local project at that exact path, then run:
  supabase login
  supabase link --project-ref ydoowtjkyicplzgzqwlb
  supabase functions deploy create-student-account

If using the Dashboard editor, paste the index.ts contents into Edge Functions > create-student-account and deploy it.

5. FRONTEND EXPECTATION
Your student-creation form should send:
{
  full_name, email, admission_no, grade, password,
  guardian_name, guardian_phone
}
The function uses body.email as the real login email. After successful creation, the student signs in with login type Student, their real email, and the password set by Super Admin.

Parent login can remain separate and use the portal's existing admission-number alias logic if that is how parent login is designed. Do not use that alias for student email login.

6. FIRST ADMIN
The function only allows an active Super Admin. Create/confirm the admin's Auth user, then ensure their public.profiles row matches that Auth UUID and has:
role = 'super_admin'
active = true
Do not create an admin by exposing a service-role key in the browser.

7. TEST WITH FICTIONAL DATA
- Sign in as Super Admin.
- Create a test student with a valid email and a password of at least 8 characters.
- Confirm the email appears in Authentication > Users.
- Confirm a profiles row exists with the same auth UUID, role student, active true, and matching admission_no.
- Confirm a students row exists with the same admission_no.
- Sign out and log in as Student using the real email/password.
- Confirm the student can only read their own student record and results.

8. IF IT FAILS
Open Edge Functions > create-student-account > Logs and inspect the error.
Common causes:
- Server function is not configured: secrets missing or secret names wrong.
- Could not create student profile: profiles schema/role constraint mismatch.
- Could not create student register record: students schema/required column mismatch.
- Invalid login credentials: user was not created, wrong email/password, or wrong login mode.

RLS WARNING
The migration does not replace your existing policies because the exact assessment-results schema and existing policies must be inspected first. Client-side filtering is not enough. Review RLS on profiles, students, and the actual results table before adding real student records.
