
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

// =====================================================
// CORS CONFIGURATION
// =====================================================

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-api-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Max-Age": "86400",
};

// =====================================================
// ALLOWED SCHOOL GRADES
// =====================================================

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

// =====================================================
// RESPONSE FUNCTION
// =====================================================

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

// =====================================================
// MAIN EDGE FUNCTION
// =====================================================

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders,
    });
  }

  if (req.method !== "POST") {
    return response({ error: "Method not allowed." }, 405);
  }

  // ===================================================
  // SUPABASE SERVER CONFIGURATION
  // ===================================================

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get(
    "SUPABASE_SERVICE_ROLE_KEY",
  );

  if (!supabaseUrl || !serviceRoleKey) {
    console.error("Missing Supabase server configuration.");

    return response(
      { error: "Server configuration is incomplete." },
      500,
    );
  }

  const supabase = createClient(
    supabaseUrl,
    serviceRoleKey,
    {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    },
  );

  // ===================================================
  // AUTHENTICATION
  // ===================================================

  const authorization = req.headers.get("Authorization");
  const token = authorization?.match(/^Bearer\s+(.+)$/i)?.[1];

  if (!token) {
    return response(
      { error: "Authentication required." },
      401,
    );
  }

  let createdUserId: string | null = null;

  // ===================================================
  // ACCOUNT ROLLBACK
  // ===================================================

  async function rollbackAccount(userId: string) {
    // Remove student record if it was created.
    const { error: studentCleanupError } = await supabase
      .from("students")
      .delete()
      .eq("user_id", userId);

    if (studentCleanupError) {
      console.error(
        "Student rollback failed:",
        studentCleanupError.message,
      );
    }

    // Deleting the Auth account should also remove its
    // profile if the profile foreign key uses ON DELETE CASCADE.
    const { error: authCleanupError } =
      await supabase.auth.admin.deleteUser(userId);

    if (authCleanupError) {
      console.error(
        "Auth rollback failed:",
        authCleanupError.message,
      );
    }
  }

  try {
    // =================================================
    // VERIFY CALLER'S LOGIN SESSION
    // =================================================

    const {
      data: { user: caller },
      error: authError,
    } = await supabase.auth.getUser(token);

    if (authError || !caller) {
      return response(
        { error: "Invalid or expired login session." },
        401,
      );
    }

    // =================================================
    // VERIFY ADMINISTRATOR OR PRINCIPAL
    // =================================================

    const {
      data: callerProfile,
      error: profileError,
    } = await supabase
      .from("profiles")
      .select("id, role, active")
      .eq("id", caller.id)
      .maybeSingle();

    if (profileError) {
      console.error(
        "Administrator profile lookup failed:",
        profileError.message,
      );

      return response(
        { error: "Could not verify user access." },
        500,
      );
    }

    const permittedRoles = [
      "super_admin",
      "principal",
    ];

    if (
      !callerProfile ||
      !permittedRoles.includes(callerProfile.role) ||
      callerProfile.active !== true
    ) {
      return response(
        {
          error:
            "Active Super Admin or Principal access required.",
        },
        403,
      );
    }

    // =================================================
    // READ REQUEST BODY
    // =================================================

    let body: Record<string, unknown>;

    try {
      body = await req.json();
    } catch {
      return response(
        { error: "Request body must be valid JSON." },
        400,
      );
    }

    const fullName =
      typeof body.full_name === "string"
        ? body.full_name.trim()
        : "";

    const email =
      typeof body.email === "string"
        ? body.email.trim().toLowerCase()
        : "";

    const admissionNo =
      typeof body.admission_no === "string"
        ? body.admission_no.trim()
        : "";

    const grade =
      typeof body.grade === "string"
        ? body.grade.trim()
        : "";

    const password =
      typeof body.password === "string"
        ? body.password
        : "";

    // =================================================
    // VALIDATE REQUIRED FIELDS
    // =================================================

    if (
      !fullName ||
      !email ||
      !admissionNo ||
      !grade ||
      !password
    ) {
      return response(
        {
          error:
            "Full name, email, admission number, grade and password are required.",
        },
        400,
      );
    }

    if (
      fullName.length > 150 ||
      admissionNo.length > 50 ||
      email.length > 254
    ) {
      return response(
        { error: "A supplied field is too long." },
        400,
      );
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return response(
        { error: "Enter a valid email address." },
        400,
      );
    }

    if (password.length < 8) {
      return response(
        {
          error: "The password must contain at least 8 characters.",
        },
        400,
      );
    }

    if (!allowedGrades.includes(grade)) {
      return response(
        { error: "Invalid grade selected." },
        400,
      );
    }

    // =================================================
    // CHECK DUPLICATE ADMISSION NUMBER
    // =================================================

    const {
      data: existingStudent,
      error: admissionError,
    } = await supabase
      .from("students")
      .select("id")
      .eq("admission_no", admissionNo)
      .maybeSingle();

    if (admissionError) {
      console.error(
        "Admission lookup failed:",
        admissionError.message,
      );

      return response(
        { error: "Could not check admission number." },
        500,
      );
    }

    if (existingStudent) {
      return response(
        { error: "Admission number already exists." },
        409,
      );
    }

    // =================================================
    // CHECK DUPLICATE PROFILE EMAIL
    // =================================================

    const {
      data: existingProfile,
      error: emailError,
    } = await supabase
      .from("profiles")
      .select("id")
      .eq("email", email)
      .maybeSingle();

    if (emailError) {
      console.error(
        "Email lookup failed:",
        emailError.message,
      );

      return response(
        { error: "Could not check email address." },
        500,
      );
    }

    if (existingProfile) {
      return response(
        { error: "Email address is already registered." },
        409,
      );
    }

    // =================================================
    // CREATE SUPABASE AUTH ACCOUNT
    // =================================================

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
        account_type: "student",
      },
    });

    if (createAuthError || !authData.user) {
      console.error(
        "CREATE STUDENT AUTH ERROR:",
        createAuthError?.message,
      );

      return response(
        {
          error: "Could not create student login account.",
          details:
            createAuthError?.message ||
            "Auth user was not returned.",
        },
        400,
      );
    }

    createdUserId = authData.user.id;

    // =================================================
    // CREATE OR UPDATE COMPLETE STUDENT PROFILE
    // =================================================

    // The database may have already created a profile
    // through create_profile_for_new_user().
    //
    // Upsert ensures that the profile contains the
    // correct admission number, role and active status.

    const {
      error: profileCreateError,
    } = await supabase
      .from("profiles")
      .upsert(
        {
          id: createdUserId,
          full_name: fullName,
          email: email,
          admission_no: admissionNo,
          role: "student",
          active: true,
        },
        {
          onConflict: "id",
        },
      );

    if (profileCreateError) {
      console.error(
        "STUDENT PROFILE ERROR:",
        profileCreateError.message,
      );

      await rollbackAccount(createdUserId);
      createdUserId = null;

      return response(
        {
          error:
            "Could not create the student's complete profile.",
          details: profileCreateError.message,
        },
        500,
      );
    }

    // =================================================
    // CREATE LINKED STUDENT RECORD
    // =================================================

    const {
      data: student,
      error: studentError,
    } = await supabase
      .from("students")
      .insert({
        user_id: createdUserId,
        full_name: fullName,
        admission_no: admissionNo,
        grade: grade,
        created_by: caller.id,
      })
      .select(
        "id, user_id, full_name, admission_no, grade",
      )
      .single();

    if (studentError || !student) {
      console.error(
        "STUDENT INSERT ERROR:",
        studentError?.message,
      );

      await rollbackAccount(createdUserId);
      createdUserId = null;

      return response(
        {
          error: "Could not save student record.",
          details:
            studentError?.message ||
            "Student record was not returned.",
          code: studentError?.code || null,
          hint: studentError?.hint || null,
        },
        500,
      );
    }

    // =================================================
    // VERIFY PROFILE AND STUDENT LINK
    // =================================================

    const {
      data: verifiedProfile,
      error: verificationError,
    } = await supabase
      .from("profiles")
      .select("id, admission_no, role, active")
      .eq("id", createdUserId)
      .single();

    if (
      verificationError ||
      !verifiedProfile ||
      verifiedProfile.admission_no !== admissionNo ||
      verifiedProfile.role !== "student" ||
      verifiedProfile.active !== true
    ) {
      console.error(
        "STUDENT ACCOUNT VERIFICATION FAILED:",
        verificationError?.message || verifiedProfile,
      );

      await rollbackAccount(createdUserId);
      createdUserId = null;

      return response(
        {
          error:
            "Student account was created but profile verification failed. Registration was rolled back.",
        },
        500,
      );
    }

    // =================================================
    // SUCCESS
    // =================================================

    createdUserId = null;

    return response(
      {
        success: true,
        message:
          "Student account, profile and student record created and linked successfully.",
        student: student,
        profile: {
          id: verifiedProfile.id,
          admission_no: verifiedProfile.admission_no,
          role: verifiedProfile.role,
          active: verifiedProfile.active,
        },
      },
      201,
    );

  } catch (error) {
    console.error(
      "UNEXPECTED CREATE STUDENT ERROR:",
      error instanceof Error
        ? error.message
        : error,
    );

    // =================================================
    // ROLLBACK PARTIALLY CREATED ACCOUNT
    // =================================================

    if (createdUserId) {
      await rollbackAccount(createdUserId);
      createdUserId = null;
    }

    return response(
      { error: "Unexpected server error." },
      500,
    );
  }
});
