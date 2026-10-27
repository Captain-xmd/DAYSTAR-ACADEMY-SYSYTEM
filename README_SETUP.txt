DAYSTAR ACADEMY LUKOLIS — SUPABASE SETUP

Included files
- index.html: your school portal configured with the Supabase project URL and publishable key.
- 001_initial_schema.sql: initial database tables, authentication profile trigger, and Row Level Security policies.

IMPORTANT
1. The publishable key is intended for browser use. Never put a Supabase secret/service-role key in index.html.
2. This setup is not live-tested against your Supabase project. The database migration must be run before the app can log in.
3. Do not enter real student records until you have tested access rules with fictional data and reviewed privacy/security.
4. No administrator account is created by these files. Create the first user in Supabase Authentication, then promote that user's profile to super_admin using the SQL Editor as described below.

STEPS
A. In Supabase, open SQL Editor → New query.
B. Open 001_initial_schema.sql in a text editor, copy all of it, paste into the SQL Editor, and click Run.
C. In Supabase, open Authentication → Users → Add user. Create the administrator with an email and a strong password that you choose. Confirm/verify the user if the dashboard offers that option.
D. In SQL Editor, run this query, replacing the email with the exact email used in step C:

update public.profiles
set role = 'super_admin', active = true
where email = 'YOUR_ADMIN_EMAIL_HERE';

E. Check that the query reports one row updated. If it reports zero rows, confirm the Auth user was created and the email matches.
F. Open the configured index.html in a browser. Sign in with the admin email/password you created.

Do not share your password, database password, or secret/service-role key. The publishable key is not a password.
