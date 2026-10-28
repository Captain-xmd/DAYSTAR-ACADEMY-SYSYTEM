// Daystar Academy Lukolis — create-student-account
// Deploy at: supabase/functions/create-student-account/index.ts
// Required server-side secrets: SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function normalizeEmail(value: string) {
  const email = value.trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("Enter a valid student email address.");
  }
  return email;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);

  // Read secret NAMES, never secret values.
  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !serviceKey) {
    return json({ error: "Server function is not configured. Check its server-side secrets." }, 500);
  }

  const authHeader = req.headers.get("Authorization");
  if (!authHeader) return json({ error: "Sign in as Super Admin first." }, 401);

  const adminClient = createClient(url, serviceKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
  const token = authHeader.replace(/^Bearer\s+/i, "");
  const { data: userData, error: userError } = await adminClient.auth.getUser(token);
  if (userError || !userData.user) {
    return json({ error: "Your session is invalid. Sign in again." }, 401);
  }

  const { data: caller, error: callerError } = await adminClient
    .from("profiles")
    .select("role,active")
    .eq("id", userData.user.id)
    .maybeSingle();
  if (callerError || !caller || caller.role !== "super_admin" || caller.active !== true) {
    return json({ error: "Only an active Super Admin can create student accounts." }, 403);
  }

  let body: any;
  try { body = await req.json(); }
  catch { return json({ error: "Invalid request body." }, 400); }

  const full_name = String(body.full_name ?? "").trim();
  const emailInput = String(body.email ?? "").trim();
  const admission_no = String(body.admission_no ?? "").trim();
  const grade = String(body.grade ?? "").trim();
  const password = String(body.password ?? "");
  const guardian_name = body.guardian_name ? String(body.guardian_name).trim() : null;
  const guardian_phone = body.guardian_phone ? String(body.guardian_phone).trim() : null;
  const validGrades = ["PP1","PP2","Grade 1","Grade 2","Grade 3","Grade 4","Grade 5","Grade 6","Grade 7","Grade 8","Grade 9"];

  if (!full_name || full_name.length > 120) return json({ error: "Enter the student's full name (up to 120 characters)." }, 400);
  if (!admission_no || admission_no.length > 50) return json({ error: "Enter a valid admission number." }, 400);
  if (!validGrades.includes(grade)) return json({ error: "Choose a valid class or grade." }, 400);
  if (password.length < 8) return json({ error: "Password must be at least 8 characters." }, 400);

  let email: string;
  try { email = normalizeEmail(emailInput); }
  catch (e) { return json({ error: e instanceof Error ? e.message : "Invalid email." }, 400); }

  const { data: existingAuth, error: authLookupError } = await adminClient.auth.admin.listUsers({ page: 1, perPage: 1000 });
  if (authLookupError) return json({ error: "Could not check existing login emails: " + authLookupError.message }, 500);
  if (existingAuth.users.some((u) => (u.email || "").toLowerCase() === email)) {
    return json({ error: "That email address already has a Supabase login." }, 409);
  }

  const { data: existingEmail, error: existingEmailError } = await adminClient
    .from("profiles").select("id").ilike("email", email).maybeSingle();
  if (existingEmailError) return json({ error: "Could not check existing email: " + existingEmailError.message }, 500);
  if (existingEmail) return json({ error: "That email address is already linked to a profile." }, 409);

  const { data: existingStudent, error: existingError } = await adminClient
    .from("students").select("id").eq("admission_no", admission_no).maybeSingle();
  if (existingError) return json({ error: "Could not check student records: " + existingError.message }, 500);
  if (existingStudent) return json({ error: "That admission number already exists in the student register." }, 409);

  const { data: existingProfile, error: profileCheckError } = await adminClient
    .from("profiles").select("id").eq("admission_no", admission_no).maybeSingle();
  if (profileCheckError) return json({ error: "Could not check profile records: " + profileCheckError.message }, 500);
  if (existingProfile) return json({ error: "A login is already linked to that admission number." }, 409);

  const { data: created, error: createError } = await adminClient.auth.admin.createUser({
    email, password, email_confirm: true,
    user_metadata: { full_name, admission_no, account_type: "student" },
  });
  if (createError || !created.user) {
    return json({ error: createError?.message || "Could not create authentication account." }, 400);
  }

  const authId = created.user.id;
  const { error: insertProfileError } = await adminClient.from("profiles").insert({
    id: authId, full_name, email, role: "student", active: true, admission_no,
  });
  if (insertProfileError) {
    await adminClient.auth.admin.deleteUser(authId);
    return json({ error: "Could not create student profile: " + insertProfileError.message }, 500);
  }

  const { error: insertStudentError } = await adminClient.from("students").insert({
    admission_no, full_name, grade, guardian_name, guardian_phone, created_by: userData.user.id,
  });
  if (insertStudentError) {
    await adminClient.from("profiles").delete().eq("id", authId);
    await adminClient.auth.admin.deleteUser(authId);
    return json({ error: "Could not create student register record: " + insertStudentError.message }, 500);
  }

  return json({ success: true, admission_no, login_email: email, message: "Student account created." }, 201);
});
