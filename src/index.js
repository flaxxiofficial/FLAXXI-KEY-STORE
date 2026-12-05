
const SESSION_DAYS = 7;
const PBKDF2_ITERATIONS = 100000;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    const cors = {
      "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers":
        "Content-Type, Authorization, X-Session-Token",
      "Content-Type": "application/json; charset=UTF-8",
    };

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: cors });

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    try {
      const db = env.DB;

      // HEALTH CHECK
      if (path === "/" && method === "GET") {
        await db.prepare("SELECT 1").first();
        return json({
          success: true,
          service: "FLAXXI CLOUD BACKEND",
          status: "online",
          database: "connected",
          version: "2.0",
          timestamp: new Date().toISOString(),
        });
      }

      // BOOTSTRAP FIRST ADMIN
      // Requires BOOTSTRAP_SECRET, ADMIN_USERNAME and ADMIN_PASSWORD
      if (path === "/api/auth/bootstrap-admin" && method === "POST") {
        if (!env.BOOTSTRAP_SECRET) {
          return json({ success: false, message: "Bootstrap disabled" }, 403);
        }

        const body = await request.json();
        if (body.secret !== env.BOOTSTRAP_SECRET) {
          return json({ success: false, message: "Invalid bootstrap secret" }, 403);
        }

        const count = await db.prepare(
          "SELECT COUNT(*) AS total FROM admins"
        ).first();

        if (Number(count.total) > 0) {
          return json({ success: false, message: "Admin already exists" }, 409);
        }

        const username = String(env.ADMIN_USERNAME || "").trim();
        const password = String(env.ADMIN_PASSWORD || "");

        if (username.length < 3 || password.length < 12) {
          return json({
            success: false,
            message: "Set ADMIN_USERNAME and ADMIN_PASSWORD (minimum 12 characters)",
          }, 400);
        }

        const salt = randomHex(16);
        const hash = await hashPassword(password, salt);

        await db.prepare(`
          INSERT INTO admins
          (username, password_hash, password_salt, full_name, is_active)
          VALUES (?, ?, ?, ?, 1)
        `).bind(username, hash, salt, "FLAXXI Admin").run();

        return json({ success: true, message: "First admin created" }, 201);
      }

      // LOGIN: ADMIN AND RESELLER SEPARATE
      if (path === "/api/auth/login" && method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        const password = String(body.password || "");
        const role = body.role;

        if (!username || !password || !["admin", "reseller"].includes(role)) {
          return json({
            success: false,
            message: "Username, password and valid role required",
          }, 400);
        }

        const table = role === "admin" ? "admins" : "resellers";

        const user = await db.prepare(
          `SELECT * FROM ${table} WHERE username = ? LIMIT 1`
        ).bind(username).first();

        if (
          !user ||
          Number(user.is_active) !== 1 ||
          !(await verifyPassword(password, user.password_salt, user.password_hash))
        ) {
          return json({ success: false, message: "Invalid credentials" }, 401);
        }

        const token = randomHex(32);
        const tokenHash = await sha256(token);
        const expires = new Date(
          Date.now() + SESSION_DAYS * 86400000
        ).toISOString();

        await db.prepare(`
          INSERT INTO sessions (token_hash, role, account_id, expires_at)
          VALUES (?, ?, ?, ?)
        `).bind(tokenHash, role, user.id, expires).run();

        return json({
          success: true,
          token,
          expires_at: expires,
          user: {
            id: user.id,
            username: user.username,
            name: role === "admin" ? user.full_name : user.display_name,
            role,
          },
        });
      }

      // AUTHENTICATED USER
      const auth = await authenticate(request, db);

      // LOGOUT
      if (path === "/api/auth/logout" && method === "POST") {
        if (!auth) return unauthorized(json);
        await db.prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(auth.tokenHash).run();

        return json({ success: true, message: "Logged out" });
      }

      // CURRENT USER
      if (path === "/api/auth/me" && method === "GET") {
        if (!auth) return unauthorized(json);
        return json({ success: true, user: auth.user });
      }

      // PUBLIC ACTIVE PLANS
      if (path === "/api/plans" && method === "GET") {
        const { results } = await db.prepare(`
          SELECT id, code, name, duration_days, price,
                 reseller_commission_rate
          FROM plans WHERE is_active = 1 ORDER BY id ASC
        `).all();

        return json({ success: true, plans: results || [] });
      }

      // ADMIN: CREATE PLAN
      if (path === "/api/plans" && method === "POST") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const b = await request.json();
        const code = String(b.code || "").trim();
        const name = String(b.name || "").trim();
        const days = Number(b.duration_days);
        const price = Number(b.price);
        const commission = Number(b.reseller_commission_rate || 0);

        if (!code || !name || !Number.isInteger(days) || days < 1 ||
            !Number.isFinite(price) || price < 0 ||
            commission < 0 || commission > 100) {
          return json({ success: false, message: "Invalid plan details" }, 400);
        }

        const result = await db.prepare(`
          INSERT INTO plans
          (code, name, duration_days, price, reseller_commission_rate)
          VALUES (?, ?, ?, ?, ?)
        `).bind(code, name, days, price, commission).run();

        return json({ success: true, id: result.meta.last_row_id }, 201);
      }

      // ADMIN: UPDATE PLAN
      const planMatch = path.match(/^\/api\/plans\/(\d+)$/);
      if (planMatch && method === "PUT") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const b = await request.json();
        const days = Number(b.duration_days);
        const price = Number(b.price);
        const commission = Number(b.reseller_commission_rate || 0);

        if (!b.name || !Number.isInteger(days) || days < 1 ||
            !Number.isFinite(price) || price < 0 ||
            commission < 0 || commission > 100) {
          return json({ success: false, message: "Invalid plan details" }, 400);
        }

        await db.prepare(`
          UPDATE plans SET name = ?, duration_days = ?, price = ?,
          reseller_commission_rate = ?, is_active = ?, updated_at = datetime('now')
          WHERE id = ?
        `).bind(
          String(b.name), days, price, commission,
          b.is_active === false ? 0 : 1, Number(planMatch[1])
        ).run();

        return json({ success: true, message: "Plan updated" });
      }

      // SETTINGS: ADMIN ONLY
      if (path === "/api/settings" && method === "GET") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const { results } = await db.prepare(
          "SELECT setting_key, setting_value, updated_at FROM admin_settings"
        ).all();

        return json({ success: true, settings: results || [] });
      }

      if (path === "/api/settings" && method === "PUT") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const b = await request.json();
        if (!b.setting_key || typeof b.setting_value !== "string") {
          return json({ success: false, message: "Invalid setting" }, 400);
        }

        await db.prepare(`
          INSERT INTO admin_settings (setting_key, setting_value)
          VALUES (?, ?)
          ON CONFLICT(setting_key) DO UPDATE SET
          setting_value = excluded.setting_value,
          updated_at = datetime('now')
        `).bind(String(b.setting_key), b.setting_value).run();

        return json({ success: true, message: "Setting saved" });
      }

      // ADMIN: CREATE RESELLER
      if (path === "/api/resellers" && method === "POST") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const b = await request.json();
        const username = String(b.username || "").trim();
        const password = String(b.password || "");
        const displayName = String(b.display_name || "").trim();
        const email = String(b.email || "").trim();
        const commission = Number(b.commission_rate ?? 10);
        const keyLimit = Number(b.key_limit ?? 100);

        if (
          username.length < 3 ||
          password.length < 12 ||
          displayName.length < 2 ||
          !Number.isFinite(commission) || commission < 0 || commission > 100 ||
          !Number.isInteger(keyLimit) || keyLimit < 1
        ) {
          return json({
            success: false,
            message: "Invalid reseller details; password must be 12+ characters",
          }, 400);
        }

        const salt = randomHex(16);
        const hash = await hashPassword(password, salt);

        const result = await db.prepare(`
          INSERT INTO resellers
          (username, password_hash, password_salt, display_name, email,
           commission_rate, key_limit, is_active, created_by_admin_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
        `).bind(
          username, hash, salt, displayName, email || null,
          commission, keyLimit, auth.user.id
        ).run();

        return json({
          success: true,
          message: "Reseller created",
          reseller_id: result.meta.last_row_id,
        }, 201);
      }

      // ADMIN: LIST RESELLERS
      if (path === "/api/resellers" && method === "GET") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const { results } = await db.prepare(`
          SELECT id, username, display_name, email, balance,
                 commission_rate, key_limit, is_active, created_at
          FROM resellers ORDER BY id DESC
        `).all();

        return json({ success: true, resellers: results || [] });
      }

      // ADMIN: ENABLE / DISABLE RESELLER
      const resellerMatch = path.match(/^\/api\/resellers\/(\d+)$/);
      if (resellerMatch && method === "PUT") {
        if (!auth || auth.user.role !== "admin") return forbidden(json);

        const b = await request.json();
        if (![0, 1].includes(Number(b.is_active))) {
          return json({ success: false, message: "is_active must be 0 or 1" }, 400);
        }

        await db.prepare(
          "UPDATE resellers SET is_active = ?, updated_at = datetime('now') WHERE id = ?"
        ).bind(Number(b.is_active), Number(resellerMatch[1])).run();

        return json({ success: true, message: "Reseller updated" });
      }

      // GENERATE LICENSE KEY: ADMIN OR RESELLER
      if (path === "/api/keys/generate" && method === "POST") {
        if (!auth) return unauthorized(json);

        const b = await request.json();
        const planId = Number(b.plan_id);
        const plan = await db.prepare(
          "SELECT * FROM plans WHERE id = ? AND is_active = 1"
        ).bind(planId).first();

        if (!plan) {
          return json({ success: false, message: "Active plan not found" }, 404);
        }

        const days = Number(b.days || plan.duration_days);
        if (!Number.isInteger(days) || days < 1 || days > 3650) {
          return json({ success: false, message: "Invalid duration" }, 400);
        }

        if (auth.user.role === "reseller") {
          const reseller = await db.prepare(
            "SELECT key_limit, is_active FROM resellers WHERE id = ?"
          ).bind(auth.user.id).first();

          const used = await db.prepare(`
            SELECT COUNT(*) AS total FROM license_keys
            WHERE generated_by_role = 'reseller' AND generated_by_id = ?
          `).bind(auth.user.id).first();

          if (!reseller || Number(reseller.is_active) !== 1 ||
              Number(used.total) >= Number(reseller.key_limit)) {
            return json({ success: false, message: "Reseller key limit reached" }, 403);
          }
        }

        const key = `FLAXXI-${randomSegment(4)}-${randomSegment(4)}-${randomSegment(4)}`;
        const sellerName = auth.user.name || auth.user.username;

        await db.prepare(`
          INSERT INTO license_keys
          (key_code, plan_id, duration_days, price,
           generated_by_role, generated_by_id, seller_name, status)
          VALUES (?, ?, ?, ?, ?, ?, ?, 'unused')
        `).bind(
          key, planId, days, Number(plan.price),
          auth.user.role, auth.user.id, sellerName
        ).run();

        return json({
          success: true,
          key_code: key,
          plan_id: planId,
          duration_days: days,
          price: Number(plan.price),
          status: "unused",
        }, 201);
      }

      // LIST LICENSE KEYS
      if (path === "/api/keys" && method === "GET") {
        if (!auth) return unauthorized(json);

        let result;

        if (auth.user.role === "admin") {
          result = await db.prepare(`
            SELECT * FROM license_keys ORDER BY id DESC LIMIT 200
          `).all();
        } else {
          result = await db.prepare(`
            SELECT * FROM license_keys
            WHERE generated_by_role = 'reseller'
            AND generated_by_id = ?
            ORDER BY id DESC LIMIT 200
          `).bind(auth.user.id).all();
        }

        return json({ success: true, keys: result.results || [] });
      }

      // BLOCK / UNBLOCK KEY
      const keyMatch = path.match(/^\/api\/keys\/(\d+)\/block$/);
      if (keyMatch && method === "PUT") {
        if (!auth) return unauthorized(json);

        const b = await request.json();
        const blocked = Number(b.is_blocked);

        if (![0, 1].includes(blocked)) {
          return json({ success: false, message: "is_blocked must be 0 or 1" }, 400);
        }

        const keyId = Number(keyMatch[1]);
        let record = await db.prepare(
          "SELECT * FROM license_keys WHERE id = ?"
        ).bind(keyId).first();

        if (!record) return json({ success: false, message: "Key not found" }, 404);

        if (auth.user.role === "reseller" &&
            (record.generated_by_role !== "reseller" ||
             Number(record.generated_by_id) !== auth.user.id)) {
          return forbidden(json);
        }

        await db.prepare(
          "UPDATE license_keys SET is_blocked = ? WHERE id = ?"
        ).bind(blocked, keyId).run();

        return json({ success: true, message: blocked ? "Key blocked" : "Key unblocked" });
      }

      // VERIFY AND ACTIVATE LICENSE KEY
      if (path === "/api/keys/verify" && method === "POST") {
        const b = await request.json();
        const code = String(b.key_code || "").trim().toUpperCase();

        if (!code) {
          return json({ success: false, message: "License key required" }, 400);
        }

        const record = await db.prepare(
          "SELECT * FROM license_keys WHERE key_code = ? LIMIT 1"
        ).bind(code).first();

        if (!record) {
          return json({ success: false, message: "Invalid license key" }, 404);
        }

        if (Number(record.is_blocked) === 1) {
          return json({ success: false, message: "License key blocked" }, 403);
        }

        if (record.status !== "unused" && record.status !== "active") {
          return json({ success: false, message: `Key is ${record.status}` }, 403);
        }

        let expiry = record.expires_at;

        if (record.status === "unused") {
          expiry = new Date(
            Date.now() + Number(record.duration_days) * 86400000
          ).toISOString();

          await db.prepare(`
            UPDATE license_keys
            SET status = 'active', activated_at = ?,
                expires_at = ?, activated_by_user_id = ?
            WHERE id = ? AND status = 'unused' AND is_blocked = 0
          `).bind(
            new Date().toISOString(),
            expiry,
            Number.isInteger(Number(b.user_id)) ? Number(b.user_id) : null,
            record.id
          ).run();
        }

        if (expiry && new Date(expiry).getTime() <= Date.now()) {
          return json({ success: false, message: "License key expired" }, 403);
        }

        return json({
          success: true,
          message: "License verified",
          key: {
            key_code: record.key_code,
            plan_id: record.plan_id,
            status: "active",
            expires_at: expiry,
          },
        });
      }

      return json({
        success: false,
        message: "Route not found",
        path,
      }, 404);

    } catch (error) {
      return json({
        success: false,
        message: "Internal Server Error",
        error: error.message,
      }, 500);
    }
  },
};

// AUTHENTICATION
async function authenticate(request, db) {
  const raw =
    request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") ||
    request.headers.get("X-Session-Token");

  if (!raw) return null;

  const tokenHash = await sha256(raw);

  const session = await db.prepare(`
    SELECT * FROM sessions
    WHERE token_hash = ? AND expires_at > datetime('now')
    LIMIT 1
  `).bind(tokenHash).first();

  if (!session) return null;

  const table = session.role === "admin" ? "admins" :
                session.role === "reseller" ? "resellers" : null;

  if (!table) return null;

  const user = await db.prepare(
    `SELECT * FROM ${table} WHERE id = ? AND is_active = 1`
  ).bind(session.account_id).first();

  if (!user) return null;

  return {
    tokenHash,
    user: {
      id: user.id,
      username: user.username,
      role: session.role,
      name: session.role === "admin" ? user.full_name : user.display_name,
    },
  };
}

// PASSWORD HASHING: PBKDF2 SHA-256
async function hashPassword(password, salt) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: encoder.encode(salt),
    iterations: PBKDF2_ITERATIONS,
    hash: "SHA-256",
  }, key, 256);

  return bytesToHex(new Uint8Array(bits));
}

async function verifyPassword(password, salt, storedHash) {
  if (!salt || !storedHash) return false;

  const actual = await hashPassword(password, salt);
  return constantTimeEqual(actual, storedHash);
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

// RANDOM AND HASH HELPERS
function randomHex(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

function randomSegment(length) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);

  return Array.from(bytes)
    .map(byte => chars[byte % chars.length])
    .join("");
}

function unauthorized(json) {
  return json({ success: false, message: "Unauthorized: Login required" }, 401);
}

function forbidden(json) {
  return json({ success: false, message: "Forbidden: Admin access required" }, 403);
}
