"use strict";
/* INDRAPROJECTS backend: Express + SQLite. Every permission is enforced here, never trusted from the browser. */
const express = require("express"), cors = require("cors"), helmet = require("helmet");
const rateLimit = require("express-rate-limit"), bcrypt = require("bcryptjs"), jwt = require("jsonwebtoken");
const Database = require("better-sqlite3"), crypto = require("crypto");
const { JWT_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD, ALLOWED_ORIGIN = "", DB_PATH = "indra.db", PORT = 3000, SEED_DEMO } = process.env;
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error("Set JWT_SECRET (32+ characters).");

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,phone TEXT DEFAULT '',role TEXT NOT NULL CHECK(role IN('admin','lead','intern')),active INTEGER NOT NULL DEFAULT 1,tl TEXT,hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,name TEXT NOT NULL,descr TEXT NOT NULL,tl TEXT,due TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,title TEXT NOT NULL,descr TEXT NOT NULL,project TEXT NOT NULL,assignee TEXT,due TEXT NOT NULL,pr TEXT NOT NULL,st TEXT NOT NULL,notes TEXT,sd TEXT,fb TEXT);
CREATE TABLE IF NOT EXISTS notifs(id INTEGER PRIMARY KEY AUTOINCREMENT,uid TEXT NOT NULL,m TEXT NOT NULL,d TEXT NOT NULL,un INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY AUTOINCREMENT,m TEXT NOT NULL,d TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_t_a ON tasks(assignee);CREATE INDEX IF NOT EXISTS ix_t_p ON tasks(project);CREATE INDEX IF NOT EXISTS ix_n ON notifs(uid);`);

/* ---------- helpers ---------- */
const uid = p => p + crypto.randomBytes(5).toString("hex");
const stamp = () => new Date().toLocaleString("en-GB", { timeZone: "Asia/Kolkata", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
const today = () => new Date().toISOString().slice(0, 10);
const bad = (m, c = 400) => { const e = new Error(m); e.status = c; throw e; };
const str = (v, min, max, name) => { v = typeof v === "string" ? v.trim() : ""; if (v.length < min || v.length > max) bad(`${name} must be ${min}-${max} characters.`); return v; };
const email = v => { v = str(v, 5, 120, "Email").toLowerCase(); if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) bad("Enter a valid email address."); return v; };
const phone = v => { v = typeof v === "string" ? v.trim() : ""; if (v && !/^[+\d][\d\s-]{7,16}$/.test(v)) bad("Enter a valid phone number."); return v; };
const date = v => { if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v) || isNaN(new Date(v))) bad("Enter a valid date."); return v; };
const pass = v => { if (typeof v !== "string" || v.length < 8 || v.length > 100) bad("Password must be 8-100 characters."); return v; };
const one = (sql, ...a) => db.prepare(sql).get(...a), all = (sql, ...a) => db.prepare(sql).all(...a), run = (sql, ...a) => db.prepare(sql).run(...a);
const notify = (to, m) => { if (to) run("INSERT INTO notifs(uid,m,d) VALUES(?,?,?)", to, m, stamp()); };
const log = m => run("INSERT INTO log(m,d) VALUES(?,?)", m, stamp());
const outU = u => ({ id: u.id, name: u.name, email: u.email, phone: u.phone || "", role: u.role, on: u.active, tl: u.tl || "" });
const outP = p => ({ id: p.id, name: p.name, desc: p.descr, tl: p.tl || "", due: p.due });
const outT = t => ({ id: t.id, title: t.title, desc: t.descr, p: t.project, to: t.assignee || "", due: t.due, pr: t.pr, st: t.st, notes: t.notes || "", sd: t.sd || "", fb: t.fb || "" });
const validLead = id => { if (!id) return ""; const l = one("SELECT id FROM users WHERE id=? AND role='lead' AND active=1", id); if (!l) bad("Choose a valid active team leader."); return id; };

/* ---------- first-run seed ---------- */
if (!one("SELECT id FROM users LIMIT 1")) {
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) throw new Error("Set ADMIN_EMAIL and ADMIN_PASSWORD for first run.");
  run("INSERT INTO users(id,name,email,role,hash) VALUES(?,?,?,?,?)", uid("U"), "Portal Admin", email(ADMIN_EMAIL), "admin", bcrypt.hashSync(pass(ADMIN_PASSWORD), 12));
  if (SEED_DEMO) {
    const pw = crypto.randomBytes(6).toString("base64url"), h = bcrypt.hashSync(pw, 12), l = uid("U"), i = uid("U"), p = uid("P");
    run("INSERT INTO users(id,name,email,role,hash) VALUES(?,?,?,?,?)", l, "Priya Nair", "priya@indraprojects.com", "lead", h);
    run("INSERT INTO users(id,name,email,role,tl,hash) VALUES(?,?,?,?,?,?)", i, "Intern Demo", "intern@indraprojects.com", "intern", l, h);
    run("INSERT INTO projects(id,name,descr,tl,due) VALUES(?,?,?,?,?)", p, "Customer Web Portal", "Responsive customer-facing portal.", l, "2027-01-31");
    console.log("Demo accounts (priya@ / intern@indraprojects.com) password:", pw);
  }
}

/* ---------- app ---------- */
const app = express();
app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({ origin: ALLOWED_ORIGIN.split(",").map(s => s.trim()).filter(Boolean), methods: ["GET", "POST"] }));
app.use(express.json({ limit: "50kb" }));
const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, message: { error: "Too many attempts. Try again in 15 minutes." } });
const apiLimit = rateLimit({ windowMs: 60 * 1000, limit: 120 });
const DUMMY = bcrypt.hashSync("x", 12);

app.get("/health", (_, r) => r.json({ ok: true }));

app.post("/api/auth/login", loginLimit, (req, res) => {
  const { email: e, password, role } = req.body || {};
  const u = typeof e === "string" ? one("SELECT * FROM users WHERE email=?", e.trim().toLowerCase()) : null;
  const ok = bcrypt.compareSync(typeof password === "string" ? password : "", u ? u.hash : DUMMY);
  if (!u || !ok || !u.active || u.role !== role) return res.status(401).json({ error: "Incorrect email, password or role." });
  res.json({ token: jwt.sign({ sub: u.id }, JWT_SECRET, { expiresIn: "8h" }), user: outU(u) });
});

/* every request below re-reads the user from the DB, so role changes and disabling apply immediately */
function auth(req, res, next) {
  try {
    const t = (req.headers.authorization || "").replace(/^Bearer /, "");
    const u = one("SELECT * FROM users WHERE id=?", jwt.verify(t, JWT_SECRET).sub);
    if (!u || !u.active) throw 0;
    req.user = u; next();
  } catch { res.status(401).json({ error: "Please sign in again." }); }
}

/* returns only the data this role may see */
app.get("/api/state", apiLimit, auth, (req, res) => {
  const me = req.user; let users, projects, tasks;
  if (me.role === "admin") {
    users = all("SELECT * FROM users"); projects = all("SELECT * FROM projects"); tasks = all("SELECT * FROM tasks");
  } else if (me.role === "lead") {
    users = all("SELECT * FROM users WHERE id=? OR (role='intern' AND tl=?)", me.id, me.id);
    projects = all("SELECT * FROM projects WHERE tl=?", me.id);
    tasks = all("SELECT * FROM tasks WHERE project IN (SELECT id FROM projects WHERE tl=?)", me.id);
  } else {
    users = all("SELECT * FROM users WHERE id=? OR id=?", me.id, me.tl || "");
    tasks = all("SELECT * FROM tasks WHERE assignee=?", me.id);
    projects = all("SELECT * FROM projects WHERE id IN (SELECT project FROM tasks WHERE assignee=?)", me.id);
  }
  res.json({
    me: me.id, users: users.map(outU), projects: projects.map(outP), tasks: tasks.map(outT),
    notifs: all("SELECT id,m,d,un FROM notifs WHERE uid=? ORDER BY id DESC LIMIT 200", me.id).map(n => ({ ...n, to: me.id })),
    log: me.role === "admin" ? all("SELECT m,d FROM log ORDER BY id DESC LIMIT 50").map(l => [l.m, l.d]) : []
  });
});

const need = (u, ...roles) => { if (!roles.includes(u.role)) bad("You do not have permission for this action.", 403); };
const myTask = (u, id) => { const t = one("SELECT t.* FROM tasks t JOIN projects p ON p.id=t.project WHERE t.id=? AND p.tl=?", id, u.id); if (!t) bad("Task not found.", 404); return t; };
const REVIEWABLE = ["Submitted", "Under Review"];

const actions = {
  "user.save"(u, b) {
    need(u, "admin"); const role = b.role; if (!["intern", "lead"].includes(role)) bad("Invalid role.");
    const f = { name: str(b.name, 3, 80, "Name"), email: email(b.email), phone: phone(b.phone) };
    const tl = role === "intern" ? validLead(b.tl) : "";
    const dup = one("SELECT id FROM users WHERE email=? AND id<>?", f.email, b.id || ""); if (dup) bad("This email already exists.");
    if (b.id) {
      const t = one("SELECT * FROM users WHERE id=?", b.id); if (!t || t.role === "admin") bad("User not found.", 404);
      run("UPDATE users SET name=?,email=?,phone=?,tl=? WHERE id=?", f.name, f.email, f.phone, role === "intern" ? tl || null : null, b.id);
      log("Updated " + f.name);
    } else {
      const id = uid("U"); run("INSERT INTO users(id,name,email,phone,role,tl,hash) VALUES(?,?,?,?,?,?,?)", id, f.name, f.email, f.phone, role, tl || null, bcrypt.hashSync(pass(b.pw), 12));
      log("Added " + f.name); if (tl) notify(tl, f.name + " was assigned to your team");
    }
  },
  "user.delete"(u, b) {
    need(u, "admin"); const t = one("SELECT * FROM users WHERE id=?", b.id);
    if (!t || t.role === "admin" || t.id === u.id) bad("This user cannot be deleted.");
    db.transaction(() => {
      run("UPDATE tasks SET assignee=NULL WHERE assignee=?", t.id); run("UPDATE users SET tl=NULL WHERE tl=?", t.id);
      run("UPDATE projects SET tl=NULL WHERE tl=?", t.id); run("DELETE FROM notifs WHERE uid=?", t.id); run("DELETE FROM users WHERE id=?", t.id);
    })(); log("Deleted " + t.name);
  },
  "user.assign"(u, b) {
    need(u, "admin"); const t = one("SELECT * FROM users WHERE id=? AND role='intern'", b.id); if (!t) bad("Intern not found.", 404);
    const tl = validLead(b.tl); run("UPDATE users SET tl=? WHERE id=?", tl || null, t.id);
    if (tl) notify(tl, t.name + " was assigned to your team"); log(t.name + " assigned to team leader");
  },
  "user.toggle"(u, b) {
    need(u, "admin"); const t = one("SELECT * FROM users WHERE id=?", b.id); if (!t || t.id === u.id) bad("Not allowed.");
    run("UPDATE users SET active=? WHERE id=?", t.active ? 0 : 1, t.id);
  },
  "user.role"(u, b) {
    need(u, "admin"); const t = one("SELECT * FROM users WHERE id=?", b.id); if (!t || t.id === u.id) bad("Not allowed.");
    if (!["admin", "lead", "intern"].includes(b.role)) bad("Invalid role.");
    db.transaction(() => {
      run("UPDATE users SET role=?,tl=NULL WHERE id=?", b.role, t.id);
      if (t.role === "lead" && b.role !== "lead") { run("UPDATE projects SET tl=NULL WHERE tl=?", t.id); run("UPDATE users SET tl=NULL WHERE tl=?", t.id); }
    })(); log(t.name + " role changed to " + b.role);
  },
  "user.reset"(u, b) { need(u, "admin"); const t = one("SELECT id FROM users WHERE id=?", b.id); if (!t) bad("User not found.", 404); run("UPDATE users SET hash=? WHERE id=?", bcrypt.hashSync(pass(b.pw), 12), t.id); },
  "project.save"(u, b) {
    need(u, "admin"); const f = { name: str(b.name, 3, 100, "Project name"), descr: str(b.desc, 1, 500, "Description"), due: date(b.due) }, tl = validLead(b.tl);
    if (b.id) { if (!one("SELECT id FROM projects WHERE id=?", b.id)) bad("Project not found.", 404); run("UPDATE projects SET name=?,descr=?,due=?,tl=? WHERE id=?", f.name, f.descr, f.due, tl || null, b.id); }
    else run("INSERT INTO projects(id,name,descr,due,tl) VALUES(?,?,?,?,?)", uid("P"), f.name, f.descr, f.due, tl || null);
    if (tl) notify(tl, "Project assigned to you: " + f.name); log(`Project "${f.name}" saved`);
  },
  "project.delete"(u, b) {
    need(u, "admin"); if (!one("SELECT id FROM projects WHERE id=?", b.id)) bad("Project not found.", 404);
    db.transaction(() => { run("DELETE FROM tasks WHERE project=?", b.id); run("DELETE FROM projects WHERE id=?", b.id); })();
  },
  "task.save"(u, b) {
    need(u, "lead");
    const f = { title: str(b.title, 3, 120, "Title"), descr: str(b.desc, 1, 1000, "Description"), due: date(b.due) };
    if (!["High", "Medium", "Low"].includes(b.pr)) bad("Invalid priority.");
    if (!one("SELECT id FROM projects WHERE id=? AND tl=?", b.p, u.id)) bad("That project is not assigned to you.", 403);
    if (!one("SELECT id FROM users WHERE id=? AND role='intern' AND tl=? AND active=1", b.to, u.id)) bad("That intern is not in your team.", 403);
    if (b.id) { myTask(u, b.id); run("UPDATE tasks SET title=?,descr=?,due=?,pr=?,project=?,assignee=? WHERE id=?", f.title, f.descr, f.due, b.pr, b.p, b.to, b.id); }
    else {
      let id; do id = "T-" + crypto.randomInt(1000, 99999); while (one("SELECT id FROM tasks WHERE id=?", id));
      run("INSERT INTO tasks(id,title,descr,project,assignee,due,pr,st) VALUES(?,?,?,?,?,?,?,'Not Started')", id, f.title, f.descr, b.p, b.to, f.due, b.pr);
      notify(b.to, "New task assigned: " + f.title); log(`Task "${f.title}" assigned`);
    }
  },
  "task.delete"(u, b) { need(u, "lead"); myTask(u, b.id); run("DELETE FROM tasks WHERE id=?", b.id); },
  "task.review"(u, b) {
    need(u, "lead"); const t = myTask(u, b.id);
    if (b.decision === "start") { if (t.st !== "Submitted") bad("Task is not waiting for review."); run("UPDATE tasks SET st='Under Review' WHERE id=?", t.id); notify(t.assignee, "Your task is under review: " + t.title); return; }
    if (!REVIEWABLE.includes(t.st)) bad("Task is not waiting for review.");
    if (b.decision === "approve") { run("UPDATE tasks SET st='Approved',fb=? WHERE id=?", b.fb ? str(b.fb, 1, 1000, "Feedback") : "Approved.", t.id); notify(t.assignee, "Approved: " + t.title); log(t.title + " approved"); }
    else if (b.decision === "changes") { const fb = str(b.fb, 5, 1000, "Feedback"); run("UPDATE tasks SET st='Revision Required',fb=? WHERE id=?", fb, t.id); notify(t.assignee, `Changes requested on ${t.title}: ${fb}`); log(t.title + " sent back for revision"); }
    else bad("Invalid decision.");
  },
  "task.status"(u, b) {
    need(u, "intern"); const t = one("SELECT * FROM tasks WHERE id=? AND assignee=?", b.id, u.id); if (!t) bad("Task not found.", 404);
    if (!["Not Started", "In Progress"].includes(b.st) || !["Not Started", "In Progress"].includes(t.st)) bad("Status cannot be changed now.");
    run("UPDATE tasks SET st=? WHERE id=?", b.st, t.id);
  },
  "task.submit"(u, b) {
    need(u, "intern"); const t = one("SELECT * FROM tasks WHERE id=? AND assignee=?", b.id, u.id); if (!t) bad("Task not found.", 404);
    if (!["Not Started", "In Progress", "Revision Required"].includes(t.st)) bad("This task cannot be submitted now.");
    run("UPDATE tasks SET st='Submitted',notes=?,sd=? WHERE id=?", str(b.notes, 10, 2000, "Completion notes"), today(), t.id);
    notify(one("SELECT tl FROM projects WHERE id=?", t.project)?.tl, `${u.name} submitted: ${t.title}`); notify(u.id, "Submission confirmed: " + t.title); log(`Task ${t.id} submitted by ${u.name}`);
  },
  announce(u, b) {
    need(u, "admin", "lead"); const m = str(b.m, 5, 500, "Message"); let ids;
    if (u.role === "admin") {
      if (!["all", "lead", "intern"].includes(b.to)) bad("Invalid audience.");
      ids = all(b.to === "all" ? "SELECT id FROM users WHERE active=1" : "SELECT id FROM users WHERE active=1 AND role=?", ...(b.to === "all" ? [] : [b.to])).map(x => x.id);
    } else ids = (b.to === "mine" ? all("SELECT id FROM users WHERE role='intern' AND tl=?", u.id) : all("SELECT id FROM users WHERE id=? AND role='intern' AND tl=?", b.to, u.id)).map(x => x.id);
    if (!ids.length) bad("No recipients found.");
    db.transaction(() => ids.forEach(id => notify(id, `Announcement from ${u.name}: ${m}`)))(); log("Announcement sent");
  },
  "notif.read"(u, b) { if (b.all) run("UPDATE notifs SET un=0 WHERE uid=?", u.id); else run("UPDATE notifs SET un=0 WHERE id=? AND uid=?", b.id, u.id); },
  "profile.save"(u, b) { run("UPDATE users SET name=?,phone=? WHERE id=?", str(b.name, 3, 80, "Name"), phone(b.phone), u.id); },
  "password.change"(u, b) { run("UPDATE users SET hash=? WHERE id=?", bcrypt.hashSync(pass(b.pw), 12), u.id); }
};

app.post("/api/action", apiLimit, auth, (req, res) => {
  const fn = Object.hasOwn(actions, req.body?.type) ? actions[req.body.type] : null;
  if (!fn) return res.status(400).json({ error: "Unknown action." });
  fn(req.user, req.body); res.json({ ok: true });
});

app.use((err, _req, res, _next) => {
  if (err.status) return res.status(err.status).json({ error: err.message });
  console.error(err); res.status(500).json({ error: "Server error." });
});
app.listen(PORT, () => console.log("INDRAPROJECTS API on port " + PORT));
