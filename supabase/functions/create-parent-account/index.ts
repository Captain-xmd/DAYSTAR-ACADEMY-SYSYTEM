
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

function parentAuthEmail(admission: string) {
  const normalized = admission.toLowerCase().replace(/[^a-z0-9._-]/g, "");

  if (!normalized) {
    throw new Error("Invalid admission number.");
  }

  return `parent-${normalized}@parents.daystaracademylukolis.com`;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return response({ error: "Method not allowed." }, 405);
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!supabaseUrl || !serviceKey) {
      return response({
        error: "Server configuration is incomplete.",
      }, 500);
    }

    const authHeader = req.headers.get("Authorization");

    if (!authHeader) {
      return response({ error: "Please sign in first." }, 401);
    }

    const token = authHeader.replace(/^Bearer\s+/i, "");

    const admin = createClient(supabaseUrl, serviceKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });

    // Verify the administrator's login.
    const { data: authData, error: authError } =
      await admin.auth.getUser(token);

    if (authError || !authData.user) {
      return response({
        error: "Your login session is invalid.",
      }, 401);
    }

    // Only active Super Admins and Principals can create parents.
    const { data: creator, error: creatorError } = await admin
      .from("profiles")
      .select("role, active")
      .eq("id", authData.user.id)
      .single();

    if (
      creatorError ||
      !creator ||
      creator.active !== true ||
      !["super_admin", "principal"].includes(creator.role)
    ) {
      return response({
        error:
          "Only an active Super Admin or Principal can create parent accounts.",
      }, 403);
    }

    const body = await req.json();

    const fullName = String(body.full_name || "").trim();
    const admissionNo = String(body.admission_no || "").trim();
    const password = String(body.password || "");

    if (!fullName || !admissionNo || !password) {
      return response({
        error:
          "Enter the parent's name, student's admission number and password.",
      }, 400);
    }

    if (password.length < 8) {
      return response({
        error: "Parent password must be at least 8 characters.",
      }, 400);
    }

    // Find the child using the admission number.
    const { data: student, error: studentError } = await admin
      .from("students")
      .select("id, admission_no, full_name")
      .eq("admission_no", admissionNo)
      .maybeSingle();

    if (studentError) {
      console.error("Student lookup failed:", studentError.message);

      return response({
        error: "Could not verify the student's admission number.",
      }, 500);
    }

    if (!student) {
      return response({
        error: "No student was found with that admission number.",
      }, 404);
    }

    // One guardian account per student admission number.
    const { data: existingParent, error: existingError } = await admin
      .from("profiles")
      .select("id")
      .eq("admission_no", student.admission_no)
      .eq("role", "guardian")
      .maybeSingle();

    if (existingError) {
      console.error("Parent lookup failed:", existingError.message);

      return response({
        error: "Could not check existing parent accounts.",
      }, 500);
    }

    if (existingParent) {
      return response({
        error:
          "A parent account already exists for this student's admission number.",
      }, 409);
    }

    const parentEmail = parentAuthEmail(student.admission_no);

    // Creating the Auth user activates the database trigger.
    // The trigger creates the guardian profile automatically.
    const { data: created, error: createError } =
      await admin.auth.admin.createUser({
        email: parentEmail,
        password,
        email_confirm: true,
        user_metadata: {
          full_name: fullName,
          admission_no: student.admission_no,
          account_type: "parent",
        },
      });

    if (createError || !created.user) {
      console.error(
        "Parent Auth creation failed:",
        createError?.message
      );

      return response({
        error:
          createError?.message || "Could not create parent account.",
      }, 400);
    }

    // Verify that the database trigger created the correct profile.
    const { data: profile, error: profileError } = await admin
      .from("profiles")
      .select("id, role, admission_no, active")
      .eq("id", created.user.id)
      .single();

    if (
      profileError ||
      !profile ||
      profile.role !== "guardian" ||
      profile.admission_no !== student.admission_no ||
      profile.active !== true
    ) {
      console.error(
        "Guardian profile verification failed:",
        profileError?.message
      );

      // Remove the Auth account if its profile is incorrect.
      await admin.auth.admin.deleteUser(created.user.id);

      return response({
        error:
          "Parent profile could not be verified. The account was removed.",
      }, 500);
    }

    return response({
      success: true,
      message: "Parent account created successfully.",
      parent_name: fullName,
      admission_no: student.admission_no,
      student_name: student.full_name,
      login_email: parentEmail,
      role: "guardian",
    });
  } catch (error) {
    console.error("Parent account function error:", error);

    return response({
      error:
        error instanceof Error
          ? error.message
          : "An unexpected error occurred.",
    }, 500);
  }
});
