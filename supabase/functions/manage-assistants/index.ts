// ஸ்ரீ அசிஸ்டன்ட்: VAO மட்டும் உதவியாளர் கணக்குகளை உருவாக்க / கடவுச்சொல் மாற்ற / நிறுத்த
import { createClient } from "npm:@supabase/supabase-js@2";

const DOMAIN = "assistant.example.com";
const ROLE_A = "கிராம உதவியாளர்";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const j = (b: unknown) =>
  new Response(JSON.stringify(b), { status: 200, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const body = await req.json().catch(() => ({}));
    const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
    const { data: u, error: ue } = await admin.auth.getUser(token);
    if (ue || !u?.user) return j({ ok: false, error: "மீண்டும் login செய்யவும்" });
    const { data: me } = await admin.from("profiles").select("role").eq("id", u.user.id).maybeSingle();
    if (!me || me.role !== "VAO") return j({ ok: false, error: "VAO மட்டுமே இதைச் செய்ய முடியும்" });

    const action = body.action;
    if (action === "list") {
      const { data: ps, error } = await admin.from("profiles").select("id,full_name,created_at")
        .eq("role", ROLE_A).order("created_at");
      if (error) throw error;
      const items = [];
      for (const p of ps || []) {
        const { data: au } = await admin.auth.admin.getUserById(p.id);
        const em = au?.user?.email || "";
        const mobile = em.endsWith("@" + DOMAIN) ? em.split("@")[0] : "";
        const bu = au?.user?.banned_until;
        items.push({ id: p.id, name: p.full_name, mobile, email: mobile ? "" : em, banned: !!(bu && new Date(bu) > new Date()) });
      }
      return j({ ok: true, items });
    }

    if (action === "create") {
      const name = String(body.name || "").trim();
      const mobile = String(body.mobile || "").trim();
      const pw = String(body.password || "");
      if (!name) return j({ ok: false, error: "பெயரை உள்ளிடவும்" });
      if (!/^\d{10}$/.test(mobile)) return j({ ok: false, error: "10 இலக்க கைபேசி எண் தேவை" });
      if (pw.length < 6) return j({ ok: false, error: "கடவுச்சொல் குறைந்தது 6 எழுத்துகள் இருக்க வேண்டும்" });
      const { data: cu, error: ce } = await admin.auth.admin.createUser({
        email: `${mobile}@${DOMAIN}`, password: pw, email_confirm: true, user_metadata: { full_name: name },
      });
      if (ce) {
        if (/already|registered|exists/i.test(ce.message)) return j({ ok: false, error: "இந்த எண்ணில் ஏற்கெனவே கணக்கு உள்ளது" });
        throw ce;
      }
      const { error: pe } = await admin.from("profiles").insert({ id: cu.user.id, full_name: name, role: ROLE_A });
      if (pe) { await admin.auth.admin.deleteUser(cu.user.id); throw pe; }
      return j({ ok: true, id: cu.user.id });
    }

    const id = String(body.user_id || "");
    const { data: tp } = await admin.from("profiles").select("role").eq("id", id).maybeSingle();
    if (!tp || tp.role !== ROLE_A) return j({ ok: false, error: "உதவியாளர் கணக்கு கிடைக்கவில்லை" });

    if (action === "reset") {
      const pw = String(body.password || "");
      if (pw.length < 6) return j({ ok: false, error: "கடவுச்சொல் குறைந்தது 6 எழுத்துகள் இருக்க வேண்டும்" });
      const { error } = await admin.auth.admin.updateUserById(id, { password: pw });
      if (error) throw error;
      return j({ ok: true });
    }
    if (action === "disable" || action === "enable") {
      const { error } = await admin.auth.admin.updateUserById(id, { ban_duration: action === "disable" ? "876000h" : "none" });
      if (error) throw error;
      return j({ ok: true });
    }
    return j({ ok: false, error: "தெரியாத செயல்" });
  } catch (e) {
    return j({ ok: false, error: String((e as Error)?.message || e) });
  }
});
