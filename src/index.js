export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Session-Token",
    };

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: {
          "Content-Type": "application/json; charset=UTF-8",
          ...corsHeaders,
        },
      });

    try {
      // 1. Root / Health Check
      if (path === "/" && method === "GET") {
        const dbCheck = await env.DB.prepare("SELECT 1 AS ok").first();
        return json({
          success: true,
          service: "FLAXXI CLOUD BACKEND",
          status: "online",
          database: dbCheck?.ok === 1 ? "connected" : "error",
          timestamp: new Date().toISOString(),
        });
      }

      // 2. Get Active Plans
      if (path === "/api/plans" && method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT * FROM plans ORDER BY id ASC"
        ).all();
        return json({ success: true, plans: results || [] });
      }

      // 3. Get System Settings
      if (path === "/api/settings" && method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT * FROM settings"
        ).all();
        return json({ success: true, settings: results || [] });
      }

      // 4. Admin / Reseller Login (HMAC Token using SESSION_SECRET)
      if (path === "/api/auth/login" && method === "POST") {
        const body = await request.json();
        const { username, password, role = "admin" } = body || {};

        if (!username || !password) {
          return json({ success: false, message: "Username and password required" }, 400);
        }

        const table = role === "reseller" ? "resellers" : "admins";
        const user = await env.DB.prepare(
          `SELECT * FROM ${table} WHERE username = ? LIMIT 1`
        )
          .bind(username)
          .first();

        if (!user || user.password !== password) {
          return json({ success: false, message: "Invalid credentials" }, 401);
        }

        const payload = JSON.stringify({
          id: user.id,
          username: user.username,
          role,
          exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
        });

        const token = await signToken(payload, env.SESSION_SECRET || "flaxxi_default_secret");
        return json({
          success: true,
          token,
          user: { id: user.id, username: user.username, role },
        });
      }

      // 5. Verify License Key (For App / Client)
      if (path === "/api/keys/verify" && method === "POST") {
        const body = await request.json();
        const { key_code, device_id } = body || {};

        if (!key_code) {
          return json({ success: false, message: "License key is required" }, 400);
        }

        const keyRecord = await env.DB.prepare(
          "SELECT * FROM keys WHERE key_code = ? LIMIT 1"
        )
          .bind(key_code.trim())
          .first();

        if (!keyRecord) {
          return json({ success: false, message: "Invalid license key" }, 404);
        }

        if (keyRecord.status && keyRecord.status !== "active" && keyRecord.status !== "unused") {
          return json({ success: false, message: `Key is ${keyRecord.status}` }, 403);
        }

        // Bind device on first activation if device_id column exists
        if (device_id && !keyRecord.device_id) {
          await env.DB.prepare(
            "UPDATE keys SET device_id = ?, status = 'active' WHERE id = ?"
          )
            .bind(device_id, keyRecord.id)
            .run();
        } else if (device_id && keyRecord.device_id && keyRecord.device_id !== device_id) {
          return json({ success: false, message: "Key bound to another device" }, 403);
        }

        if (keyRecord.expires_at && new Date(keyRecord.expires_at).getTime() < Date.now()) {
          return json({ success: false, message: "License key expired" }, 403);
        }

        return json({
          success: true,
          message: "License verified",
          key: {
            key_code: keyRecord.key_code,
            plan_id: keyRecord.plan_id,
            expires_at: keyRecord.expires_at || null,
          },
        });
      }

      // 6. Generate License Key (Protected Route)
      if (path === "/api/keys/generate" && method === "POST") {
        const authUser = await verifyAuth(request, env.SESSION_SECRET || "flaxxi_default_secret");
        if (!authUser) {
          return json({ success: false, message: "Unauthorized" }, 401);
        }

        const body = await request.json();
        const { prefix = "FLAXXI", plan_id = 1, days = 30 } = body || {};
        const generatedKey = `${prefix}-${randomSegment(4)}-${randomSegment(4)}-${randomSegment(4)}`;
        const expiresAt = new Date(Date.now() + Number(days) * 24 * 60 * 60 * 1000).toISOString();

        await env.DB.prepare(
          "INSERT INTO keys (key_code, plan_id, status, expires_at) VALUES (?, ?, 'unused', ?)"
        )
          .bind(generatedKey, plan_id, expiresAt)
          .run();

        return json({
          success: true,
          key_code: generatedKey,
          plan_id,
          expires_at: expiresAt,
        });
      }

      // 7. List All Keys (Protected Route)
      if (path === "/api/keys" && method === "GET") {
        const authUser = await verifyAuth(request, env.SESSION_SECRET || "flaxxi_default_secret");
        if (!authUser) {
          return json({ success: false, message: "Unauthorized" }, 401);
        }

        const { results } = await env.DB.prepare(
          "SELECT * FROM keys ORDER BY id DESC LIMIT 100"
        ).all();
        return json({ success: true, keys: results || [] });
      }

      return json({ success: false, message: "Route not found", path }, 404);
    } catch (err) {
      return json(
        {
          success: false,
          message: "Internal Server Error",
          error: err.message,
        },
        500
      );
    }
  },
};

function randomSegment(len) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  for (let i = 0; i < len; i++) {
    out += chars[arr[i] % chars.length];
  }
  return out;
}

async function signToken(payloadStr, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payloadStr));
  const b64Payload = btoa(payloadStr);
  const b64Sig = btoa(String.fromCharCode(...new Uint8Array(sig)));
  return `${b64Payload}.${b64Sig}`;
}

async function verifyAuth(request, secret) {
  const authHeader =
    request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") ||
    request.headers.get("X-Session-Token");
  if (!authHeader || !authHeader.includes(".")) return null;

  try {
    const [b64Payload, b64Sig] = authHeader.split(".");
    const payloadStr = atob(b64Payload);
    const expected = await signToken(payloadStr, secret);
    if (expected !== authHeader) return null;

    const data = JSON.parse(payloadStr);
    if (data.exp && data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}
