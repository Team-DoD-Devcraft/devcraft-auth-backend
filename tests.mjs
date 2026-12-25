import mongoose from "mongoose";
import { PDFDocument } from "pdf-lib";
import { readdirSync, statSync, writeFileSync, mkdirSync, renameSync, unlinkSync } from "node:fs";
import { authDatabaseName } from "./dist/auth-database.js";
import { parseEnv } from "node:util";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawn, execFileSync } from "node:child_process";
import { setTimeout as wait } from "node:timers/promises";
import { MongoMemoryReplSet } from "mongodb-memory-server-core";
import { chromium } from "playwright-core";
import { createServer } from "node:net";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import express from "express";
import nodemailer from "nodemailer";
import { Account } from "./dist/models.js";
import { mentorRoutes } from "./dist/mentor.js";

test("local auth and Arena templates agree on the central issuer and JWKS endpoint", () => {
  const auth = parseEnv(readFileSync(new URL("./.env.example", import.meta.url), "utf8"));
  const arena = parseEnv(readFileSync(new URL("../devcraft-debug-arena-backend/.env.example", import.meta.url), "utf8"));
  assert.equal(auth.PORT, "5006");
  assert.equal(auth.AUTH_ISSUER, "https://localhost:5006");
  assert.equal(arena.AUTH_ISSUER, auth.AUTH_ISSUER);
  assert.equal(arena.AUTH_JWKS_URL, auth.AUTH_ISSUER + "/.well-known/jwks.json");
});

test("MongoDB validation accepts replica-set seed lists and SRV URIs", () => {
  const seeds = "mongodb://user:pass%40word@a.example:27017,b.example:27018";
  const srv = "mongodb+srv://user:pass%40word@cluster.example";
  for (const prefix of [seeds, srv]) {
    const uri = prefix + "/devcraft_auth?authSource=admin&tls=true";
    assert.equal(authDatabaseName(uri, "production"), "devcraft_auth");
    for (const path of [
      "/other", "/", "/devcraft_auth_test", "/other?dbName=devcraft_auth",
      "/devcraft_auth?DBNAME=other",
    ]) {
      assert.throws(() => authDatabaseName(prefix + path, "production"), /Dedicated auth database required/);
    }
    assert.equal(authDatabaseName(prefix + "/devcraft_auth_test1", "test"), "devcraft_auth_test1");
    assert.throws(() => authDatabaseName(prefix + "/other", "test"), /Dedicated auth database required/);
  }
});

test("malformed credential-bearing MongoDB URIs produce a sanitized error", () => {
  const uri = "mongodb+srv://private-user:" + randomBytes(16).toString("hex") + "@a.example,b.example/devcraft_auth";
  assert.throws(() => authDatabaseName(uri, "production"), {
    message: "Invalid MongoDB connection string.",
  });
});

test("production rejects the file-based mail transport", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "devcraft-production-mail-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  execFileSync(process.execPath, ["--input-type=module", "-e", [
    'import assert from "node:assert/strict";',
    'import { sendVerification } from "./dist/mail.js";',
    'await assert.rejects(sendVerification("mentor@example.test", "123456", "https://example.test"), /SMTP transport is not configured/);',
  ].join("\n")], {
    env: { ...process.env, NODE_ENV: "production", MAIL_TRANSPORT: "file", DEV_MAIL_DIR: directory },
    stdio: "pipe",
  });
  assert.deepEqual(readdirSync(directory), []);
});

test("automatic approval sends verification emails to multiple registered recipients without per-recipient config", async (t) => {
  const prevEnv = {
    NODE_ENV: process.env.NODE_ENV,
    MAIL_TRANSPORT: process.env.MAIL_TRANSPORT,
    MAIL_FROM_EMAIL: process.env.MAIL_FROM_EMAIL,
    MAIL_FROM_NAME: process.env.MAIL_FROM_NAME,
    SMTP_HOST: process.env.SMTP_HOST,
    SMTP_PORT: process.env.SMTP_PORT,
    SMTP_USER: process.env.SMTP_USER,
    SMTP_PASSWORD: process.env.SMTP_PASSWORD,
    SMTP_TEST_RECIPIENT: process.env.SMTP_TEST_RECIPIENT,
    OTP_SECRET: process.env.OTP_SECRET,
  };
  t.after(() => {
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  process.env.NODE_ENV = "development";
  process.env.MAIL_TRANSPORT = "smtp";
  process.env.MAIL_FROM_NAME = "DevCraft";
  process.env.MAIL_FROM_EMAIL = "noreply@example.test";
  process.env.SMTP_HOST = "smtp.example.test";
  process.env.SMTP_PORT = "465";
  process.env.SMTP_USER = "smtp-user@example.test";
  process.env.SMTP_PASSWORD = "mock-smtp-password";
  delete process.env.SMTP_TEST_RECIPIENT;
  process.env.OTP_SECRET = "0123456789abcdef0123456789abcdef";

  const sentMessages = [];
  let failNextSend = false;
  t.mock.method(nodemailer, "createTransport", () => ({
    sendMail: async (msg) => {
      if (failNextSend) throw new Error("Simulated SMTP failure");
      sentMessages.push(msg);
      return { messageId: "mock-id" };
    },
  }));

  const storedAccounts = new Map([
    ["507f1f77bcf86cd799439011", { id: "507f1f77bcf86cd799439011", _id: "507f1f77bcf86cd799439011", email: "alice@example.test", application: { status: "pending" } }],
    ["507f1f77bcf86cd799439012", { id: "507f1f77bcf86cd799439012", _id: "507f1f77bcf86cd799439012", email: "bob@example.test", application: { status: "pending" } }],
    ["507f1f77bcf86cd799439013", { id: "507f1f77bcf86cd799439013", _id: "507f1f77bcf86cd799439013", email: "carol@example.test", application: { status: "pending" } }],
  ]);

  t.mock.method(Account, "findOneAndUpdate", async (filter) => {
    const acc = storedAccounts.get(String(filter._id));
    if (!acc) return null;
    if (filter["application.status"] && acc.application.status !== filter["application.status"]) return null;
    if (filter["application.status"] === "pending") acc.application.status = "approved";
    return acc;
  });
  const updateCalls = [];
  t.mock.method(Account, "updateOne", async (filter, update) => {
    updateCalls.push({ filter, update });
    return { modifiedCount: 1 };
  });

  const app = express();
  app.use(express.json());
  mentorRoutes(app, {
    origin: "http://localhost:5173",
    derive: async () => Buffer.alloc(64),
    admin: (req, res, next) => {
      if (req.headers.authorization !== "Bearer admin-token") {
        res.sendStatus(403);
        return;
      }
      res.locals.adminId = "admin-1";
      next();
    },
  });

  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => server.close());
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  // 1. Unauthorized caller cannot trigger approval emails
  const unauthRes = await fetch(`${baseUrl}/api/auth/admin/mentors/507f1f77bcf86cd799439011/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision: "approved" }),
  });
  assert.equal(unauthRes.status, 403);
  assert.equal(sentMessages.length, 0);

  // 2. Approving Alice and Bob sends emails to their stored addresses (ignoring any spoofed body email) without changing SMTP config
  for (const [id, expectedEmail] of [
    ["507f1f77bcf86cd799439011", "alice@example.test"],
    ["507f1f77bcf86cd799439012", "bob@example.test"],
  ]) {
    const res = await fetch(`${baseUrl}/api/auth/admin/mentors/${id}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer admin-token" },
      body: JSON.stringify({ decision: "approved", email: "attacker@example.test" }),
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: "approved", delivery: "sent" });
  }
  assert.equal(sentMessages.length, 2);
  assert.equal(sentMessages[0].to.address, "alice@example.test");
  assert.equal(sentMessages[1].to.address, "bob@example.test");
  for (const msg of sentMessages) {
    assert.match(msg.text, /http:\/\/localhost:5173\/mentor\/verify/);
    assert.match(msg.text, /Verification code: \d{6}/);
  }

  // 3. Delivery failure preserves approval status, unsets otpDigest, and reports delivery: "failed"
  failNextSend = true;
  const failRes = await fetch(`${baseUrl}/api/auth/admin/mentors/507f1f77bcf86cd799439013/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer admin-token" },
    body: JSON.stringify({ decision: "approved" }),
  });
  assert.equal(failRes.status, 200);
  assert.deepEqual(await failRes.json(), { status: "approved", delivery: "failed" });
  const lastUpdate = updateCalls.at(-1);
  assert.equal(lastUpdate.update.$set["application.delivery"], "failed");
  assert.equal(lastUpdate.update.$unset["application.otpDigest"], 1);
});

async function port() {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const value = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return value;
}
test(
  "real browser signup, Arena access, session rotation, login and logout",
  { timeout: 480000 },
  async (t) => {
    const temp = mkdtempSync(join(tmpdir(), "devcraft-test-"));
    const children = [];
    let browser, db;
    t.after(async () => {
      await browser?.close();
      for (const child of children) child.kill();
      await db?.stop();
      rmSync(temp, { recursive: true, force: true });
    });
    const arena = resolve("../devcraft-debug-arena-backend"),
      frontend = resolve("../devcraft");
    const cached = join(
      arena,
      ".npm-cache/mongodb-binaries/mongod-x64-win32-7.0.24.exe",
    );
    const systemBinary =
      process.env.MONGOMS_SYSTEM_BINARY ||
      (existsSync(cached) ? cached : undefined);
    db = await MongoMemoryReplSet.create({
      binary: { version: "7.0.24", systemBinary },
      replSet: { count: 1 },
    });
    const openssl =
      process.env.OPENSSL ||
      (process.platform === "win32"
        ? "C:/Program Files/Git/usr/bin/openssl.exe"
        : "openssl");
    const key = join(temp, "tls.key"),
      cert = join(temp, "cert.pem"),
      sign = join(temp, "sign.pem");
    execFileSync(
      openssl,
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout",
        key,
        "-out",
        cert,
      ],
      { stdio: "ignore" },
    );
    execFileSync(openssl, ["genpkey", "-algorithm", "RSA", "-out", sign], {
      stdio: "ignore",
    });
    const authPort = await port(),
      webPort = await port(),
      arenaPort = await port();
    const origin = "http://localhost:" + webPort,
      issuer = "https://localhost:" + authPort,
      arenaUrl = "http://localhost:" + arenaPort;
    function start(args, env, cwd = temp, stdio = "ignore") {
      const child = spawn(process.execPath, args, {
        cwd,
        windowsHide: true,
        env: {
          ...process.env,
          NODE_ENV: "test",
          NODE_EXTRA_CA_CERTS: cert,
          DOTENV_CONFIG_PATH: join(temp, ".env"),
          ...env,
        },
        stdio,
      });
      children.push(child);
    }
    const config = { AUTH_ISSUER: issuer, AUTH_AUDIENCE: "devcraft-arena" };
    start([resolve("dist/server.js")], {
      ...config,
      PORT: authPort,
      MONGODB_URI: db.getUri("devcraft_auth_test"),
      FRONTEND_ORIGIN: origin,
      TLS_KEY_FILE: key,
      TLS_CERT_FILE: cert,
      JWT_PRIVATE_KEY_FILE: sign,
      OTP_SECRET: randomBytes(32).toString("hex"), MAIL_TRANSPORT: "file", DEV_MAIL_DIR: join(temp, "mail"),
    });
    start([join(arena, "dist/server.js")], {
      ...config,
      PORT: arenaPort,
      EVALUATOR_IMAGE: process.env.EVALUATOR_IMAGE || "devcraft-arena-evaluator:local",
      EVALUATOR_MODE: "docker",
      MONGO_URI: db.getUri("devcraft_debug_arena"),
      FRONTEND_URL: origin,
      AUTH_JWKS_URL: issuer + "/.well-known/jwks.json",
      AUTH_ALGORITHMS: "RS256",
      AUTH_ROLES_CLAIM: "roles",
      AUTH_SCOPES_CLAIM: "scope",
      AUTH_LEARNER_ROLES: "student",
      AUTH_LEARNER_SCOPES: "arena:play",
    });
    start(
      [
        "--input-type=module", "-e", [
          "const { createServer } = await import(process.argv[1]);",
          "const server = await createServer({ cacheDir: process.argv[2],",
          '  server: { host: "localhost", port: Number(process.argv[3]), strictPort: true } });',
          "await server.listen();",
        ].join("\n"),
        pathToFileURL(createRequire(join(frontend, "package.json")).resolve("vite")).href,
        join(temp, "vite-cache"),
        String(webPort),
      ],
      { CENTRAL_AUTH_URL: issuer, VITE_ARENA_API_URL: arenaUrl },
      frontend,
      "inherit",
    );
    for (const url of [
      origin,
      arenaUrl + "/api/auth/me",
      origin + "/api/auth/me",
    ]) {
      let ready = false;
      for (let i = 0; i < 300; i++) {
        try {
          const r = await fetch(url);
          if (r.ok || r.status === 401) {
            ready = true;
            break;
          }
        } catch {}
        await wait(200);
      }
      assert.ok(ready, "service startup " + url);
    }
    browser = await chromium.launch({
      channel: process.env.TEST_BROWSER_CHANNEL || "msedge",
      headless: true,
    });
    const page = await browser.newPage();
    await page.goto(origin + "/arena");
    await page.waitForURL("**/login?**");
    await page.goto(origin + "/signup?redirect=%2Farena");
    const email = "Student@example.test",
      password = randomBytes(24).toString("base64url");
    const inputs = page.locator("form input");
    for (const [index, value] of [
      "Test",
      "Student",
      "123456789",
      email,
      password,
      password,
    ].entries())
      await inputs.nth(index).fill(value);
    await page.locator("button[type=submit]").click();
    await page.waitForURL("**/arena");
    const token = await page.evaluate(() =>
      sessionStorage.getItem("devcraft_access_token"),
    );
    assert.ok(token);
    for (const path of [
      "/api/auth/me",
      "/api/v1/arena/sessions",
      "/api/v1/arena/me/xp",
      "/api/v1/arena/me/badges",
      "/api/v1/leaderboards/weekly",
    ]) {
      const r = await fetch(arenaUrl + path, {
        headers: { Authorization: "Bearer " + token },
      });
      assert.equal(r.status, 200, path);
    }
    const headers = {
      Origin: origin,
      "Content-Type": "application/json",
      "X-DevCraft-Request": "1",
    };
    function post(path, body, extra = {}) {
      return fetch(origin + "/api/auth/" + path, {
        method: "POST",
        headers: { ...headers, ...extra },
        body: JSON.stringify(body),
      });
    }
    assert.equal(
      (
        await post("register", {
          email: email.toLowerCase(),
          password,
          fullName: "Repeat",
        })
      ).status,
      409,
    );
    assert.equal(
      (
        await post("register", {
          email,
          password,
          fullName: "Repeat",
          role: "admin",
        })
      ).status,
      400,
    );
    assert.equal(
      (await post("login", { email, password: "wrong" })).status,
      401,
    );
    assert.equal(
      (await post("refresh", {}, { Origin: "https://other.test" })).status,
      403,
    );
    const initial = (await page.context().cookies()).find(
      (c) => c.name === "__Host-devcraft_refresh",
    );
    assert.ok(initial?.httpOnly && initial.secure);
    const refreshed = page.waitForResponse(
      (r) => r.url().endsWith("/api/auth/refresh") && r.status() === 200,
    );
    await page.reload();
    await refreshed;
    assert.equal(
      (
        await post(
          "refresh",
          {},
          { Cookie: initial.name + "=" + initial.value },
        )
      ).status,
      401,
    );
    await page.getByRole("button", { name: "Account menu" }).click();
    await page.getByText("Sign Out", { exact: true }).click();
    await page.waitForURL("**/login");
    await page.goto(origin + "/dashboard");
    await page.waitForURL("**/login?**");
    await page.locator("#login-email").fill(email);
    await page.locator("#login-password").fill(password);
    await page.locator("button[type=submit]").click();
    await page.waitForURL("**/dashboard");
    const stats = page.getByRole("region", { name: "Your stats" });
    await stats.getByText(/0 XP, Level \d/).waitFor();
    await stats.getByText(/Awaiting first publication|Unranked/).waitFor();
    await stats.getByText("Earned badges", { exact: false }).getByText("0", { exact: true }).waitFor();
    // Mentor lifecycle uses the same isolated database, signer, frontend and Arena.
    const connection = await mongoose.createConnection(db.getUri("devcraft_auth_test")).asPromise();
    t.after(() => connection.close());
    const accounts = connection.collection('accounts');
    const pdf = await PDFDocument.create(); pdf.addPage();
    const cv = Buffer.from(await pdf.save()).toString('base64');
    const application = { firstName: 'Maya', lastName: 'Mentor', email: 'mentor@example.test', password,
      confirmPassword: password, professionalTitle: 'Software Engineer', organization: 'DevCraft Test',
      qualifications: 'BSc Computer Science', experience: 5, expertise: ['TypeScript', 'React'],
      biography: 'I help learners build reliable applications.', portfolio: 'https://example.test/mentor', terms: true, cv };
    async function call(path, body, token) {
      let response = await post(path, body, token ? { Authorization: 'Bearer ' + token } : {});
      if (response.status === 429 && response.headers.get('retry-after')) {
        await wait((Number(response.headers.get('retry-after')) + 1) * 1000);
        response = await post(path, body, token ? { Authorization: 'Bearer ' + token } : {});
      }
      return response;
    }
    async function get(path, token) { return fetch(origin + '/api/auth/' + path, { headers: token ? { Authorization: 'Bearer ' + token } : {} }); }
    async function codeFromMail() {
      const files = readdirSync(join(temp, 'mail')).filter(f => f.endsWith('.eml'));
      const messages = files.map(f => ({ text: readFileSync(join(temp, 'mail', f), 'utf8'), time: statSync(join(temp, 'mail', f)).mtimeMs })).sort((a,b) => b.time - a.time);
      const code = messages[0]?.text.match(/code:\s*(\d{6})/i)?.[1]; assert.ok(code, 'local mail contains OTP'); return code;
    }
    await t.test('CV validation, duplicate identities and public role injection', async () => {
      assert.equal((await call('mentor/apply', { ...application, cv: Buffer.from('fake pdf').toString('base64') })).status, 400);
      assert.equal((await call('mentor/apply', { ...application, cv: Buffer.alloc(5 * 1024 * 1024 + 1).toString('base64') })).status, 413);
      assert.equal((await call('mentor/apply', { ...application, terms: false })).status, 400);
      assert.equal((await call('mentor/apply', { ...application, role: 'admin' })).status, 400);
      assert.equal((await call('mentor/apply', { ...application, email })).status, 409);
    });
    await page.goto(origin + '/mentor/signup');
    for (const [name, value] of Object.entries(application)) {
      if (['cv', 'terms', 'expertise'].includes(name)) continue;
      await page.locator(`[name="${name}"]`).fill(String(value));
    }
    await page.locator('[name="expertise"]').fill('TypeScript, React');
    await page.locator('[name="cv"]').setInputFiles({ name: 'cv.pdf', mimeType: 'application/pdf', buffer: Buffer.from(cv, 'base64') });
    await page.locator('[name="terms"]').check();
    mkdirSync(resolve('test-artifacts'), { recursive: true });
    await page.screenshot({ path: resolve('test-artifacts/mentor-registration.png'), fullPage: true });
    await page.getByRole('button', { name: 'Submit mentor application' }).click();
    await page.waitForURL('**/mentor/confirmation');
    const mentor = await accounts.findOne({ email: application.email }); assert.ok(mentor);
    assert.equal(mentor.application.status, 'pending');
    assert.equal((await call('mentor/apply', application)).status, 409);
    assert.equal((await call('register', { email: application.email, password, fullName: 'Student' })).status, 409);
    assert.equal((await call('login', { email: application.email, password })).status, 403);
    assert.equal((await call('mentor/verify', { email: application.email, code: '123456' })).status, 400);
    await t.test('admin authorization and private CV storage', async () => {
      assert.equal((await get('admin/mentors')).status, 401);
      assert.equal((await get('admin/mentors', token)).status, 403);
      assert.equal((await get(`admin/mentors/${mentor._id}/cv`, token)).status, 403);
      assert.equal((await call(`admin/mentors/${mentor._id}/decision`, { decision: 'approved' }, token)).status, 403);
    });
    // Trusted operator provisioning, against only this disposable test DB.
    const passwordFile = join(temp, 'admin-password'); writeFileSync(passwordFile, password);
    execFileSync(process.execPath, ['--import', 'tsx', 'provision-admin.ts', 'admin@example.test', 'Test Admin', passwordFile], {
      cwd: resolve('.'), env: { ...process.env, NODE_ENV: 'test', DOTENV_CONFIG_PATH: join(temp, '.env'), MONGODB_URI: db.getUri('devcraft_auth_test') }, stdio: 'pipe', windowsHide: true,
    });
    const adminLogin = await call('login', { email: 'admin@example.test', password });
    assert.equal(adminLogin.status, 200); const adminToken = (await adminLogin.json()).accessToken;
    const listing = await (await get('admin/mentors', adminToken)).json();
    assert.equal(listing.applications.length, 1);
    assert.ok(!listing.applications[0].hash && !listing.applications[0].application.cv && !listing.applications[0].application.otpDigest);
    assert.equal((await get(`admin/mentors/${mentor._id}/cv`, adminToken)).status, 200);
    await page.goto(origin + '/login'); await page.locator('#login-email').fill('admin@example.test'); await page.locator('#login-password').fill(password);
    await page.locator('button[type=submit]').click(); await page.waitForURL('**/admin/mentors');
    await page.getByRole('button', { name: /Maya Mentor/ }).click();
    const downloaded = page.waitForEvent('download'); await page.getByRole('button', { name: 'Download CV securely' }).click(); await downloaded;
    await page.getByRole('button', { name: 'Approve application' }).click();
    await page.getByText('Application approved. Verification email sent.').waitFor();
    mkdirSync(resolve('test-artifacts'), { recursive: true });
    await page.screenshot({ path: resolve('test-artifacts/admin-review.png'), fullPage: true });
    let code = await codeFromMail();
    const reviewed = await accounts.findOne({ _id: mentor._id });
    assert.equal(reviewed.application.status, 'approved'); assert.ok(reviewed.application.reviewer && reviewed.application.reviewedAt);
    assert.notEqual(reviewed.application.otpDigest, code);
    assert.equal((await call('login', { email: application.email, password })).status, 403);
    assert.equal((await call(`admin/mentors/${mentor._id}/decision`, { decision: 'rejected', reason: 'late' }, adminToken)).status, 409);
    await t.test('OTP attempts, expiry, resend controls and safe delivery failures', async () => {
      const wrong = code === '000000' ? '000001' : '000000';
      for (let i = 0; i < 5; i++) assert.equal((await call('mentor/verify', { email: application.email, code: wrong })).status, 400);
      assert.equal((await call('mentor/verify', { email: application.email, code })).status, 400);
      assert.equal((await call(`admin/mentors/${mentor._id}/resend`, {}, adminToken)).status, 429);
      await accounts.updateOne({ _id: mentor._id }, { $set: { 'application.resendAfter': new Date(0) } });
      assert.equal((await call(`admin/mentors/${mentor._id}/resend`, {}, adminToken)).status, 200);
      code = await codeFromMail();
      await accounts.updateOne({ _id: mentor._id }, { $set: { 'application.otpExpires': new Date(0) } });
      assert.equal((await call('mentor/verify', { email: application.email, code })).status, 400);
      await accounts.updateOne({ _id: mentor._id }, { $set: { 'application.resendAfter': new Date(0), 'application.sendCount': 5 } });
      assert.equal((await call(`admin/mentors/${mentor._id}/resend`, {}, adminToken)).status, 429);
      await accounts.updateOne({ _id: mentor._id }, { $set: { 'application.sendWindow': new Date(0) } });
      renameSync(join(temp, 'mail'), join(temp, 'mail-backup')); writeFileSync(join(temp, 'mail'), 'block directory');
      assert.equal((await call(`admin/mentors/${mentor._id}/resend`, {}, adminToken)).status, 503);
      assert.equal((await accounts.findOne({ _id: mentor._id })).application.delivery, 'failed');
      assert.ok(!(await accounts.findOne({ _id: mentor._id })).application.otpDigest);
      unlinkSync(join(temp, 'mail')); renameSync(join(temp, 'mail-backup'), join(temp, 'mail'));
      await accounts.updateOne({ _id: mentor._id }, { $set: { 'application.resendAfter': new Date(0) } });
      assert.equal((await call(`admin/mentors/${mentor._id}/resend`, {}, adminToken)).status, 200);
      code = await codeFromMail();
    });
    await page.getByRole('button', { name: 'Sign out' }).click(); await page.waitForURL('**/login');
    await page.goto(origin + '/mentor/verify');
    await page.getByLabel('Email address').fill(application.email); await page.getByLabel('Verification code').fill(code);
    await page.getByRole('button', { name: 'Verify email', exact: true }).click(); await page.getByText('Email verified', { exact: true }).waitFor();
    assert.equal((await call('mentor/verify', { email: application.email, code })).status, 400);
    await page.screenshot({ path: resolve('test-artifacts/mentor-verified.png'), fullPage: true });
    await page.getByRole('link', { name: 'Continue to login' }).click();
    await page.locator('#login-email').fill(application.email); await page.locator('#login-password').fill(password); await page.locator('button[type=submit]').click();
    await page.waitForURL('**/mentor'); await page.getByText('Mentor workspace', { exact: true }).waitFor();
    const mentorToken = await page.evaluate(() => sessionStorage.getItem('devcraft_access_token'));
    const claims = JSON.parse(Buffer.from(mentorToken.split('.')[1], 'base64url')); assert.deepEqual(claims.roles, ['mentor']); assert.equal(claims.scope, ''); assert.equal(claims.sub, String(mentor._id));
    assert.equal((await fetch(arenaUrl + '/api/v1/arena/me/xp', { headers: { Authorization: 'Bearer ' + mentorToken } })).status, 403);
    assert.equal((await get('admin/mentors', mentorToken)).status, 403);
    await page.goto(origin + '/arena'); await page.waitForURL('**/mentor');
    await page.reload(); await page.getByText('Mentor workspace', { exact: true }).waitFor();
    await page.setViewportSize({ width: 390, height: 844 }); await page.screenshot({ path: resolve('test-artifacts/mentor-mobile.png'), fullPage: true });
    await t.test('rejection, status privacy and concurrent single activation', async () => {
      const rejected = { ...application, email: 'rejected@example.test' };
      assert.equal((await call('mentor/apply', rejected)).status, 201);
      const row = await accounts.findOne({ email: rejected.email });
      assert.equal((await call(`admin/mentors/${row._id}/decision`, { decision: 'rejected', reason: 'More experience needed.' }, adminToken)).status, 200);
      const denied = await call('login', { email: rejected.email, password }); assert.equal(denied.status, 403); assert.equal((await denied.json()).reason, 'More experience needed.');
      assert.equal((await call('login', { email: rejected.email, password: 'wrong' })).status, 401);
      assert.equal((await call('mentor/verify', { email: rejected.email, code })).status, 400);
      const concurrent = { ...application, email: 'concurrent@example.test' };
      assert.equal((await call('mentor/apply', concurrent)).status, 201);
      const row2 = await accounts.findOne({ email: concurrent.email });
      assert.equal((await call(`admin/mentors/${row2._id}/decision`, { decision: 'approved' }, adminToken)).status, 200);
      const concurrentCode = await codeFromMail();
      const responses = await Promise.all([1,2].map(() => call('mentor/verify', { email: concurrent.email, code: concurrentCode })));
      assert.deepEqual(responses.map(r => r.status).sort(), [200, 400]);
      const adminClaims = JSON.parse(Buffer.from(adminToken.split('.')[1], 'base64url')); assert.deepEqual(adminClaims.roles, ['admin']); assert.equal(adminClaims.scope, '');
    });
  },
);
