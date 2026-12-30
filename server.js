const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

const host = process.env.HOST || "0.0.0.0";
const port = Number(process.env.PORT) || 3000;
const root = __dirname;
const dbPath = process.env.DB_PATH || path.join(root, "quiz-results.db");
const db = new DatabaseSync(dbPath);
const sessions = new Map();
const SESSION_COOKIE = "cyber_safety_session";
const SESSION_MAX_AGE = 12 * 60 * 60 * 1000;

db.exec(`
  PRAGMA busy_timeout = 5000;
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS quiz_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    participant_name TEXT NOT NULL,
    score INTEGER NOT NULL,
    total_questions INTEGER NOT NULL,
    completed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    message TEXT NOT NULL,
    submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);
try { db.exec("ALTER TABLE quiz_attempts ADD COLUMN user_id INTEGER REFERENCES users(id)"); } catch (error) {
  if (!String(error.message).includes("duplicate column")) throw error;
}

const correctAnswers = [1, 2, 2, 3, 1, 2, 1, 1, 0, 1, 2, 0, 1, 2, 1];
const mimeTypes = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8" };
function sendJson(response, status, data, headers = {}) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  response.end(JSON.stringify(data));
}
function readBody(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", chunk => {
      body += chunk;
      if (body.length > 20_000) { reject(new Error("Request too large.")); request.destroy(); }
    });
    request.on("end", () => {
      try { resolve(JSON.parse(body || "{}")); } catch { reject(new Error("Invalid JSON.")); }
    });
    request.on("error", reject);
  });
}
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  return `${salt}:${crypto.scryptSync(password, salt, 64).toString("hex")}`;
}
function passwordMatches(password, stored) {
  const [salt, key] = String(stored).split(":");
  if (!salt || !key) return false;
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(key, "hex");
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
function sessionFor(request) {
  const cookies = Object.fromEntries((request.headers.cookie || "").split(";").map(part => {
    const index = part.indexOf("=");
    return index < 0 ? ["", ""] : [part.slice(0, index).trim(), decodeURIComponent(part.slice(index + 1).trim())];
  }));
  const id = cookies[SESSION_COOKIE];
  const session = id && sessions.get(id);
  if (!session || session.expiresAt < Date.now()) { if (id) sessions.delete(id); return null; }
  session.expiresAt = Date.now() + SESSION_MAX_AGE;
  return session;
}
function clearSession(request, response) {
  const cookies = Object.fromEntries((request.headers.cookie || "").split(";").map(part => {
    const index = part.indexOf("=");
    return index < 0 ? ["", ""] : [part.slice(0, index).trim(), decodeURIComponent(part.slice(index + 1).trim())];
  }));
  const id = cookies[SESSION_COOKIE];
  if (id) sessions.delete(id);
  const secure = process.env.PUBLIC_DEPLOYMENT === "true" ? "; Secure" : "";
  response.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);
}
function startSession(response, user) {
  const id = crypto.randomBytes(32).toString("hex");
  sessions.set(id, { user, expiresAt: Date.now() + SESSION_MAX_AGE });
  const secure = process.env.PUBLIC_DEPLOYMENT === "true" ? "; Secure" : "";
  response.setHeader("Set-Cookie", `${SESSION_COOKIE}=${id}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_MAX_AGE / 1000}${secure}`);
}
function requireRole(response, session, role) {
  if (!session || session.user.role !== role) {
    sendJson(response, 401, { error: role === "admin" ? "Admin sign-in required." : "Please sign in to continue." });
    return false;
  }
  return true;
}
function safeUser(row) { return { id: Number(row.id), name: row.name, email: row.email, role: row.role || "user" }; }

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, `http://${request.headers.host || `${host}:${port}`}`);
  const session = sessionFor(request);
  try {
    if (request.method === "GET" && url.pathname === "/api/session") {
      return sendJson(response, 200, { user: session ? session.user : null });
    }
    if (request.method === "GET" && url.pathname === "/api/admin/status") {
      const configuredByEnvironment = Boolean(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD);
      const publicDeployment = process.env.PUBLIC_DEPLOYMENT === "true";
      const setupKeyConfigured = Boolean(process.env.ADMIN_SETUP_KEY);
      const adminCount = Number(db.prepare("SELECT COUNT(*) AS count FROM admins").get().count);
      const setupAvailable = adminCount === 0 && !configuredByEnvironment && (!publicDeployment || setupKeyConfigured);
      return sendJson(response, 200, { setupAvailable, setupKeyRequired: publicDeployment, setupBlocked: adminCount === 0 && publicDeployment && !setupKeyConfigured });
    }
    if (request.method === "POST" && url.pathname === "/api/admin/setup") {
      const input = await readBody(request);
      const name = typeof input.name === "string" ? input.name.trim() : "";
      const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
      const password = typeof input.password === "string" ? input.password : "";
      if (!name || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length < 8 || password.length > 200) {
        return sendJson(response, 400, { error: "Enter a name, valid email, and password with at least 8 characters." });
      }
      if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) return sendJson(response, 403, { error: "Admin setup is disabled because server admin credentials are configured." });
      if (process.env.PUBLIC_DEPLOYMENT === "true") {
        const expected = Buffer.from(process.env.ADMIN_SETUP_KEY || "");
        const supplied = Buffer.from(typeof input.setupKey === "string" ? input.setupKey : "");
        if (!expected.length || supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
          return sendJson(response, 403, { error: "The one-time admin setup key is missing or incorrect." });
        }
      }
      try {
        db.exec("BEGIN IMMEDIATE");
        const adminCount = Number(db.prepare("SELECT COUNT(*) AS count FROM admins").get().count);
        if (adminCount > 0) {
          db.exec("ROLLBACK");
          return sendJson(response, 409, { error: "The first admin account has already been created. Please sign in." });
        }
        const result = db.prepare("INSERT INTO admins (name, email, password_hash) VALUES (?, ?, ?)").run(name, email, hashPassword(password));
        db.exec("COMMIT");
        const user = { id: Number(result.lastInsertRowid), name, email, role: "admin" };
        startSession(response, user);
        return sendJson(response, 201, { user });
      } catch (error) {
        try { db.exec("ROLLBACK"); } catch {}
        if (String(error.message).includes("UNIQUE")) return sendJson(response, 409, { error: "An admin account with that email already exists." });
        throw error;
      }
    }
    if (request.method === "POST" && url.pathname === "/api/register") {
      const input = await readBody(request);
      const name = typeof input.name === "string" ? input.name.trim() : "";
      const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
      const password = typeof input.password === "string" ? input.password : "";
      if (!name || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length < 8 || password.length > 200) {
        return sendJson(response, 400, { error: "Enter a name, valid email, and password with at least 8 characters." });
      }
      try {
        const result = db.prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)").run(name, email, hashPassword(password));
        const user = { id: Number(result.lastInsertRowid), name, email, role: "user" };
        startSession(response, user);
        return sendJson(response, 201, { user });
      } catch (error) {
        if (String(error.message).includes("UNIQUE")) return sendJson(response, 409, { error: "An account with that email already exists." });
        throw error;
      }
    }
    if (request.method === "POST" && (url.pathname === "/api/login" || url.pathname === "/api/admin/login")) {
      const input = await readBody(request);
      const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
      const password = typeof input.password === "string" ? input.password : "";
      const adminLogin = url.pathname === "/api/admin/login";
      let user;
      if (adminLogin) {
        const adminEmail = process.env.ADMIN_EMAIL;
        const adminPassword = process.env.ADMIN_PASSWORD;
        const supplied = Buffer.from(password);
        const configured = Buffer.from(adminPassword || "");
        if (adminEmail && adminPassword && email === adminEmail.toLowerCase() && supplied.length === configured.length && crypto.timingSafeEqual(supplied, configured)) {
          user = { id: 0, name: "Administrator", email: adminEmail, role: "admin" };
        }
        if (!user) {
          const row = db.prepare("SELECT id, name, email, password_hash FROM admins WHERE email = ?").get(email);
          if (row && passwordMatches(password, row.password_hash)) user = { id: Number(row.id), name: row.name, email: row.email, role: "admin" };
        }
      } else {
        const row = db.prepare("SELECT id, name, email, password_hash FROM users WHERE email = ?").get(email);
        if (row && passwordMatches(password, row.password_hash)) user = safeUser(row);
      }
      if (!user) {
        clearSession(request, response);
        return sendJson(response, 401, { error: "Wrong email or password. Please try again." });
      }
      startSession(response, user);
      return sendJson(response, 200, { user });
    }
    if (request.method === "POST" && url.pathname === "/api/logout") {
      clearSession(request, response);
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "POST" && url.pathname === "/api/attempts") {
      if (!requireRole(response, session, "user")) return;
      const submission = await readBody(request);
      const answers = submission.answers;
      if (!Array.isArray(answers) || answers.length !== correctAnswers.length || answers.some(answer => !Number.isInteger(answer) || answer < 0 || answer > 3)) {
        return sendJson(response, 400, { error: "Answer all quiz questions before submitting." });
      }
      const score = answers.reduce((total, answer, index) => total + (answer === correctAnswers[index] ? 1 : 0), 0);
      const result = db.prepare("INSERT INTO quiz_attempts (participant_name, score, total_questions, user_id) VALUES (?, ?, ?, ?)").run(session.user.name, score, correctAnswers.length, session.user.id);
      return sendJson(response, 201, { id: Number(result.lastInsertRowid), score, total: correctAnswers.length });
    }
    if (request.method === "POST" && url.pathname === "/api/feedback") {
      if (!requireRole(response, session, "user")) return;
      const input = await readBody(request);
      const message = typeof input.message === "string" ? input.message.trim() : "";
      if (!message || message.length > 1000) return sendJson(response, 400, { error: "Feedback must be between 1 and 1000 characters." });
      const result = db.prepare("INSERT INTO feedback (user_id, message) VALUES (?, ?)").run(session.user.id, message);
      return sendJson(response, 201, { id: Number(result.lastInsertRowid) });
    }
    if (request.method === "GET" && url.pathname === "/api/admin/data") {
      if (!requireRole(response, session, "admin")) return;
      const attempts = db.prepare("SELECT a.id, a.participant_name AS name, u.email, a.score, a.total_questions AS total, a.completed_at AS completedAt FROM quiz_attempts a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC").all();
      const feedback = db.prepare("SELECT f.id, u.name, u.email, f.message, f.submitted_at AS submittedAt FROM feedback f JOIN users u ON u.id = f.user_id ORDER BY f.id DESC").all();
      return sendJson(response, 200, { attempts, feedback });
    }
    if (request.method !== "GET" && request.method !== "HEAD") return sendJson(response, 405, { error: "Method not allowed." });
    const requestedPath = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
    const filePath = path.resolve(root, `.${requestedPath}`);
    if (!filePath.startsWith(root + path.sep) || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) { response.writeHead(404); return response.end("Not found"); }
    response.writeHead(200, { "Content-Type": mimeTypes[path.extname(filePath)] || "application/octet-stream" });
    if (request.method === "HEAD") return response.end();
    fs.createReadStream(filePath).pipe(response);
  } catch (error) {
    console.error("Request failed:", error);
    if (!response.headersSent) sendJson(response, 500, { error: "The request could not be completed. Please try again." });
  }
});

server.listen(port, host, () => {
  console.log(`Cyber Safety Quiz running on port ${port}`);
  console.log(`On this computer: http://127.0.0.1:${port}`);
  console.log("On another device, use this computer's local Wi-Fi IP address and the same port.");
  console.log(`SQLite database: ${dbPath}`);
});
