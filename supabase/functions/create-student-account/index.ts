
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const allowedGrades = [
  "PP1",
  "PP2",
  "Grade 1",
  "Grade 2",
  "Grade 3",
  "Grade 4",
  "Grade 5",
  "Grade 6",
  "Grade 7",
  "Grade 8",
  "Grade 9",
];

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return response({ error: "Method not allowed." }, 405);
  }

  
const supabaseUrl = Deno.env.get("PROJECT_URL");
const serviceRoleKey = Deno.env.get("SERVICE_ROLE_KEY");


  if (!supabaseUrl || !serviceRoleKey) {
  console.error("Missing configuration:", {
    projectUrlPresent: Boolean(supabaseUrl),
    serviceRoleKeyPresent: Boolean(serviceRoleKey),
  });

  return response(
    { error: "Server configuration is incomplete." },
    500,
  );
}

  const authorization = req.headers.get("Authorization");
  const token = authorization?.match(/^Bearer\s+(.+)$/i)?.[1];

  if (!token) {
    return response({ error: "Authentication required." }, 401);
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });

  let createdUserId: string | null = null;

  try {
    // Verify the caller's access token.
    const {
      data: { user: caller },
      error: authError,
    } = await supabase.auth.getUser(token);

    if (authError || !caller) {
      return response({ error: "Invalid or expired login session." }, 401);
    }

    // Confirm the caller is an active Super Admin.
    const { data: adminProfile, error: profileError } = await supabase
      .from("profiles")
      .select("id, role, active")
      .eq("id", caller.id)
      .maybeSingle();

    if (profileError) {
      console.error("Admin profile lookup failed:", profileError.message);
      return response({ error: "Could not verify administrator access." }, 500);
    }

    if (
      !adminProfile ||
      adminProfile.role !== "super_admin" ||
      adminProfile.active !== true
    ) {
      return response({ error: "Active Super Admin access required." }, 403);
    }

    let body: Record<string, unknown>;

    try {
      body = await req.json();
    } catch {
      return response({ error: "Request body must be valid JSON." }, 400);
    }

    const fullName =
      typeof body.full_name === "string" ? body.full_name.trim() : "";
    const email =
      typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const admissionNo =
      typeof body.admission_no === "string"
        ? body.admission_no.trim()
        : "";
    const grade = typeof body.grade === "string" ? body.grade.trim() : "";
    const password =
      typeof body.password === "string" ? body.password : "";

    if (!fullName || !email || !admissionNo || !grade || !password) {
      return response(
        {
          error:
            "full_name, email, admission_no, grade and password are required.",
        },
        400,
      );
    }

    if (fullName.length > 150 || admissionNo.length > 50) {
      return response({ error: "A supplied field is too long." }, 400);
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return response({ error: "Enter a valid email address." }, 400);
    }

    if (password.length < 8) {
      return response(
        { error: "The password must contain at least 8 characters." },
        400,
      );
    }

    if (!allowedGrades.includes(grade)) {
      return response({ error: "Invalid grade selected." }, 400);
    }

    // Check existing student admission numbers.
    const { data: existingStudent, error: admissionError } = await supabase
      .from("students")
      .select("id")
      .eq("admission_no", admissionNo)
      .maybeSingle();

    if (admissionError) {
      console.error("Admission lookup failed:", admissionError.message);
      return response({ error: "Could not check admission number." }, 500);
    }

    if (existingStudent) {
      return response({ error: "Admission number already exists." }, 409);
    }

    // Check profile email duplicates.
    const { data: existingProfile, error: emailError } = await supabase
      .from("profiles")
      .select("id")
      .eq("email", email)
      .maybeSingle();

    if (emailError) {
      console.error("Email lookup failed:", emailError.message);
      return response({ error: "Could not check email address." }, 500);
    }

    if (existingProfile) {
      return response({ error: "Email address is already registered." }, 409);
    }

    // Create the student's Supabase Auth account.
    const {
      data: authData,
      error: createAuthError,
    } = await supabase.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: {
        full_name: fullName,
        admission_no: admissionNo,
      },
    });

    if (createAuthError || !authData.user) {
      console.error("Auth user creation failed:", createAuthError?.message);
      return response(
        {
          error: createAuthError?.message || "Could not create login account.",
        },
        400,
      );
    }

    createdUserId = authData.user.id;

    // Create the user's profile.
    const { error: insertProfileError } = await supabase
      .from("profiles")
      .insert({
        id: createdUserId,
        full_name: fullName,
        email,
        role: "student",
        active: true,
      });

    if (insertProfileError) {
      console.error("Profile insert failed:", insertProfileError.message);
      await supabase.auth.admin.deleteUser(createdUserId);
      createdUserId = null;

      return response(
        { error: "Could not create profile. Check the profiles table schema." },
        500,
      );
    }

    // Create the student's school record.
    const { data: student, error: studentError } = await supabase
      .from("students")
      .insert({
        user_id: createdUserId,
        full_name: fullName,
        admission_no: admissionNo,
        grade,
        created_by: caller.id,
      })
      .select("id, user_id, full_name, admission_no, grade")
      .single();

    if (studentError) {
      console.error("Student insert failed:", studentError.message);

      // Roll back the profile and Auth user to avoid an orphaned account.
      await supabase.from("profiles").delete().eq("id", createdUserId);
      await supabase.auth.admin.deleteUser(createdUserId);
      createdUserId = null;

      return response(
        { error: "Could not save student record. Check the students table schema." },
        500,
      );
    }

    return response(
      {
        success: true,
        message: "Student account created successfully.",
        student,
      },
      201,
    );
  } catch (error) {
    console.error(
      "Unexpected create-student-account error:",
      error instanceof Error ? error.message : error,
    );

    if (createdUserId) {
      await supabase.from("students").delete().eq("user_id", createdUserId);
      await supabase.from("profiles").delete().eq("id", createdUserId);
      await supabase.auth.admin.deleteUser(createdUserId);
    }

    return response({ error: "Unexpected server error." }, 500);
  }
});
