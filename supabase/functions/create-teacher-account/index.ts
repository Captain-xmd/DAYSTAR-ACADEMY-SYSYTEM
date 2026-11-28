import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers":
        "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), {
        status,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

Deno.serve(async (req) => {
    if (req.method === "OPTIONS") {
        return new Response("ok", { headers: corsHeaders });
    }

    if (req.method !== "POST") {
        return json({ error: "Method not allowed" }, 405);
    }

    const supabaseUrl = Deno.env.get("PROJECT_URL")!;
    const anonKey = Deno.env.get("PUBLIC_ANON_KEY")!;
    const serviceKey = Deno.env.get("SERVICE_ROLE_KEY")!;

    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) {
        return json({ error: "Please sign in first." }, 401);
    }

    const admin = createClient(supabaseUrl, serviceKey, {
        auth: { persistSession: false },
    });

    const userClient = createClient(supabaseUrl, anonKey, {
        auth: { persistSession: false },
        global: { headers: { Authorization: authHeader } },
    });

    const { data: authData, error: authError } =
        await userClient.auth.getUser();

    if (authError || !authData.user) {
        return json({ error: "Invalid login session." }, 401);
    }

    const { data: caller, error: callerError } = await admin
        .from("profiles")
        .select("role, active")
        .eq("id", authData.user.id)
        .single();

    if (
        callerError ||
        !caller?.active ||
        !["super_admin", "principal"].includes(caller.role)
    ) {
        return json({
            error: "Only active Super Admins and Principals can create teachers.",
        }, 403);
    }

    let createdUserId: string | null = null;

    try {
        const body = await req.json();

        const fullName = String(body.full_name ?? "").trim();
        const email = String(body.email ?? "").trim().toLowerCase();
        const password = String(body.password ?? "");
        const phone = String(body.phone ?? "").trim() || null;

        if (!fullName || !email || !password) {
            return json({
                error: "Full name, email and password are required.",
            }, 400);
        }

        if (password.length < 8) {
            return json({
                error: "Password must contain at least 8 characters.",
            }, 400);
        }

        // Do not create a second directory entry for an existing email.
        const { data: existingStaff, error: staffCheckError } = await admin
            .from("staff")
            .select("id")
            .ilike("email", email)
            .limit(1);

        if (staffCheckError) throw staffCheckError;

        if (existingStaff?.length) {
            return json({
                error: "This email already exists in the staff directory. Please resolve that existing record first.",
            }, 409);
        }

        // Create the Supabase Auth account.
        const { data: newAuth, error: createError } =
            await admin.auth.admin.createUser({
                email,
                password,
                email_confirm: true,
                user_metadata: { full_name: fullName },
            });

        if (createError) throw createError;
        if (!newAuth.user) throw new Error("Could not create teacher login.");

        createdUserId = newAuth.user.id;

        // The existing Auth trigger creates the initial profile.
        const { data: profile, error: profileError } = await admin
            .from("profiles")
            .update({
                full_name: fullName,
                email,
                role: "teacher",
                active: true,
                updated_at: new Date().toISOString(),
            })
            .eq("id", createdUserId)
            .select("id")
            .single();

        if (profileError || !profile) {
            throw profileError ?? new Error("Teacher profile was not created.");
        }

        // Generate a staff number if one was not supplied.
        const staffNo =
            String(body.staff_no ?? "").trim() ||
            `TCH-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

        // Create the staff directory entry linked to the profile.
        const { error: directoryError } = await admin
            .from("staff")
            .insert({
                profile_id: createdUserId,
                staff_no: staffNo,
                full_name: fullName,
                job_title: "Teacher",
                email,
                phone,
            });

        if (directoryError) throw directoryError;

        return json({
            success: true,
            message: "Teacher account and staff record created successfully.",
            teacher: {
                id: createdUserId,
                full_name: fullName,
                email,
                staff_no: staffNo,
                role: "teacher",
            },
        });
    } catch (error) {
        // Roll back the Auth account if a later step fails.
        if (createdUserId) {
            await admin.auth.admin.deleteUser(createdUserId);
        }

        console.error("Create teacher error:", error);

        return json({
            error: error instanceof Error
                ? error.message
                : "Could not create teacher account.",
        }, 400);
    }
});
