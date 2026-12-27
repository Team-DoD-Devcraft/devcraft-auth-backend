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
import { Account, AuthAuditLog, canLogin } from "./dist/models.js";
import { mentorRoutes } from "./dist/mentor.js";
import { sendStudentVerification } from "./dist/mail.js";
import {
  issuePasswordResetToken,
  issueStudentVerificationCode,
  purposeScopedDigest,
  safeHexEqual,
  setAccountSuspensionInternal,
  updateAccountRolesInternal,
} from "./dist/auth-lifecycle.js";
import {
  hasRole,
  InvalidRoleError,
  primaryRole,
  resolveAccountRoles,
  tokenScopeForRoles,
  validateRolesArray,
} from "./dist/roles.js";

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

  const { MentorApplication, MentorInvitation } = await import("./dist/models.js");
  const storedApps = new Map([
    ["507f1f77bcf86cd799439011", { _id: "507f1f77bcf86cd799439011", applicationRef: "MNT-1", emailNormalized: "alice@example.test", status: "pending" }],
    ["507f1f77bcf86cd799439012", { _id: "507f1f77bcf86cd799439012", applicationRef: "MNT-2", emailNormalized: "bob@example.test", status: "pending" }],
    ["507f1f77bcf86cd799439013", { _id: "507f1f77bcf86cd799439013", applicationRef: "MNT-3", emailNormalized: "carol@example.test", status: "pending" }],
  ]);

  t.mock.method(MentorApplication, "findOneAndUpdate", async (filter) => {
    const appDoc = storedApps.get(String(filter._id));
    if (!appDoc || !["pending", "under_review"].includes(appDoc.status)) return null;
    appDoc.status = "approved";
    return appDoc;
  });
  t.mock.method(MentorInvitation, "create", async (doc) => ({ _id: "inv-" + doc.applicationRef, ...doc }));
  const invUpdates = [];
  t.mock.method(MentorInvitation, "updateOne", async (filter, update) => {
    invUpdates.push({ filter, update });
    return { modifiedCount: 1 };
  });
  t.mock.method(AuthAuditLog, "create", async (doc) => doc);

  const app = express();
  app.use(express.json());
  mentorRoutes(app, {
    origin: "http://localhost:5173",
    derive: async () => Buffer.alloc(64),
    resolveAuthenticatedAccount: async () => null,
    revokeSessions: async () => {},
    admin: (req, res, next) => {
      if (req.headers.authorization !== "Bearer admin-token") {
        res.sendStatus(403);
        return;
      }
      res.locals.adminId = "507f1f77bcf86cd799439099";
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

  // 2. Approving Alice and Bob sends invitation emails to their stored addresses without changing SMTP config
  for (const [id] of [
    ["507f1f77bcf86cd799439011", "alice@example.test"],
    ["507f1f77bcf86cd799439012", "bob@example.test"],
  ]) {
    const res = await fetch(`${baseUrl}/api/auth/admin/mentors/${id}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer admin-token" },
      body: JSON.stringify({ decision: "approved", email: "attacker@example.test" }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, "approved");
    assert.equal(body.delivery, "sent");
  }
  assert.equal(sentMessages.length, 2);
  assert.equal(sentMessages[0].to.address, "alice@example.test");
  assert.equal(sentMessages[1].to.address, "bob@example.test");
  for (const msg of sentMessages) {
    assert.match(msg.text, /http:\/\/localhost:5173\/mentor\/register#token=/);
  }

  // 3. Delivery failure preserves approval status and marks invitation delivery_failed
  failNextSend = true;
  const failRes = await fetch(`${baseUrl}/api/auth/admin/mentors/507f1f77bcf86cd799439013/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer admin-token" },
    body: JSON.stringify({ decision: "approved" }),
  });
  assert.equal(failRes.status, 200);
  const failBody = await failRes.json();
  assert.equal(failBody.status, "approved");
  assert.equal(failBody.delivery, "failed");
  const lastUpdate = invUpdates.at(-1);
  assert.equal(lastUpdate.update.$set.status, "delivery_failed");
});

test("multi-role resolution, legacy compatibility, revocation, and suspension lifecycle", () => {
  // 1. Legacy single-role compatibility
  const legacyStudent = { role: "student" };
  assert.deepEqual(resolveAccountRoles(legacyStudent), ["student"]);
  assert.equal(tokenScopeForRoles(resolveAccountRoles(legacyStudent)), "arena:play");
  assert.equal(canLogin(legacyStudent), true);

  const legacyMentorPending = { role: "mentor", application: { status: "pending" } };
  const legacyMentorActive = { role: "mentor", application: { status: "active" } };
  assert.deepEqual(resolveAccountRoles(legacyMentorActive), ["mentor"]);
  assert.equal(tokenScopeForRoles(resolveAccountRoles(legacyMentorActive)), "");
  assert.equal(canLogin(legacyMentorPending), false);
  assert.equal(canLogin(legacyMentorActive), true);

  // Invitation-registered mentors (no legacy application subdoc) rely on emailVerified: true
  assert.equal(canLogin({ roles: ["mentor"], emailVerified: true }), true);
  assert.equal(canLogin({ roles: ["mentor"], emailVerified: false }), false);
  assert.equal(canLogin({ roles: ["mentor"], emailVerified: true, suspended: true }), false);

  const legacyAdmin = { role: "admin" };
  assert.deepEqual(resolveAccountRoles(legacyAdmin), ["admin"]);
  assert.equal(hasRole(legacyAdmin, "admin"), true);
  assert.equal(canLogin(legacyAdmin), true);

  // 2. Multiple-role resolution & deduplication
  const multi = validateRolesArray(["student", "mentor", "student"]);
  assert.deepEqual(multi, ["student", "mentor"]);
  assert.equal(tokenScopeForRoles(multi), "arena:play");
  assert.equal(primaryRole(multi), "mentor");
  assert.equal(canLogin({ roles: multi, application: { status: "pending" } }), true);

  // 3. Invalid roles rejected; missing/empty roles never default to student
  assert.throws(() => validateRolesArray(["superuser"]), InvalidRoleError);
  assert.throws(() => validateRolesArray("admin"), InvalidRoleError);
  assert.throws(() => resolveAccountRoles({ role: "curator" }), InvalidRoleError);
  assert.throws(() => resolveAccountRoles({ roles: "student" }), InvalidRoleError);
  assert.equal(canLogin({ role: "curator" }), false);
  assert.equal(hasRole({ role: "curator" }, "student"), false);

  assert.deepEqual(resolveAccountRoles({}), []);
  assert.equal(canLogin({}), false);
  assert.equal(hasRole({}, "student"), false);

  // 4. Revoked roles cannot reappear through legacy fallback
  const demoted = { role: "admin", roles: ["student"] };
  assert.deepEqual(resolveAccountRoles(demoted), ["student"]);
  assert.equal(hasRole(demoted, "admin"), false);

  const allRevoked = { role: "admin", roles: [] };
  assert.deepEqual(resolveAccountRoles(allRevoked), []);
  assert.equal(canLogin(allRevoked), false);
  assert.equal(hasRole(allRevoked, "admin"), false);

  // 5. Suspended accounts are denied login/refresh/admin access
  assert.equal(canLogin({ roles: ["student"], suspended: true }), false);
  assert.equal(canLogin({ roles: ["admin"], suspended: true }), false);
  assert.equal(canLogin({ roles: ["mentor"], application: { status: "active" }, suspended: true }), false);

  // 6. Legacy student compatibility vs newly registered unverified student
  assert.equal(canLogin({ role: "student" }), true);
  assert.equal(canLogin({ roles: ["student"], emailVerified: false }), false);
  assert.equal(canLogin({ roles: ["student"], emailVerified: true }), true);
});

test("purpose-separated student verification and password reset lifecycles with concurrency and audit safeguards", async (t) => {
  const prevSecret = process.env.OTP_SECRET;
  process.env.OTP_SECRET = "0123456789abcdef0123456789abcdef";
  t.after(() => {
    if (prevSecret === undefined) delete process.env.OTP_SECRET;
    else process.env.OTP_SECRET = prevSecret;
  });

  // 1. Purpose separation: digests for student-verify and password-reset cannot be exchanged
  const id = "507f1f77bcf86cd799439021";
  const svDigest = purposeScopedDigest("student-verify", id, "123456");
  const prDigest = purposeScopedDigest("password-reset", id, "123456");
  assert.notEqual(svDigest, prDigest);
  assert.equal(safeHexEqual(svDigest, svDigest), true);
  assert.equal(safeHexEqual(svDigest, prDigest), false);

  // 2. Student verification code issuance, cooldown, and delivery failure cleanup
  let resendBlocked = false;
  const updateOneMock0 = t.mock.method(Account, "updateOne", async (_filter, update) => {
    if (update?.$set?.["studentVerification.delivery"] === "failed") {
      assert.equal(update.$unset["studentVerification.otpDigest"], 1);
    }
    return { modifiedCount: 1 };
  });
  const findOneAndUpdateMock0 = t.mock.method(Account, "findOneAndUpdate", async (filter) => {
    if (filter?.suspended?.$ne === true && resendBlocked) return null;
    return { _id: id, id, email: "student@example.test" };
  });

  const sentCodes = [];
  const res1 = await issueStudentVerificationCode(id, "http://localhost:5173", async (email, code) => {
    sentCodes.push({ email, code });
  });
  assert.equal(res1, "sent");
  assert.equal(sentCodes.length, 1);
  assert.match(sentCodes[0].code, /^\d{6}$/);

  resendBlocked = true;
  const limited = await issueStudentVerificationCode(id, "http://localhost:5173", async () => {
    throw new Error("Should not send when rate-limited");
  });
  assert.equal(limited, "limited");

  resendBlocked = false;
  const failed = await issueStudentVerificationCode(id, "http://localhost:5173", async () => {
    throw new Error("SMTP error");
  });
  assert.equal(failed, "failed");

  // 3. Password reset token issuance, 64-hex length, and failure cleanup
  const sentTokens = [];
  const pr1 = await issuePasswordResetToken(id, "http://localhost:5173", async (email, token) => {
    sentTokens.push({ email, token });
  });
  assert.equal(pr1, "sent");
  assert.equal(sentTokens.length, 1);
  assert.match(sentTokens[0].token, /^[0-9a-f]{64}$/);

  const prFail = await issuePasswordResetToken(id, "http://localhost:5173", async () => {
    throw new Error("SMTP error");
  });
  assert.equal(prFail, "failed");

  // 4. Last-admin protection & audit logging during role update and suspension
  const actorId = new mongoose.Types.ObjectId();
  const targetObjId = new mongoose.Types.ObjectId();
  const targetDoc = {
    _id: targetObjId,
    id: targetObjId.toHexString(),
    role: "admin",
    roles: ["admin"],
    suspended: false,
    toObject() {
      return { role: this.role, roles: this.roles, suspended: this.suspended };
    },
  };
  const findByIdMock1 = t.mock.method(Account, "findById", async () => targetDoc);
  const countDocsMock1 = t.mock.method(Account, "countDocuments", async () => 1);
  const audits = [];
  t.mock.method(AuthAuditLog, "create", async (entry) => {
    audits.push(entry);
    return entry;
  });

  const lastAdminDemote = await updateAccountRolesInternal(actorId, targetDoc.id, ["student"], async () => {});
  assert.equal(lastAdminDemote.status, 409);

  const selfSuspend = await setAccountSuspensionInternal(targetObjId, targetDoc.id, true, "test", async () => {});
  assert.equal(selfSuspend.status, 409);

  const lastAdminSuspend = await setAccountSuspensionInternal(actorId, targetDoc.id, true, "test", async () => {});
  assert.equal(lastAdminSuspend.status, 409);

  // When 2 admins exist, suspension revokes sessions and writes audit log
  const countDocsMock1b = t.mock.method(Account, "countDocuments", async () => 2);
  let revokedCount = 0;
  const suspendOk = await setAccountSuspensionInternal(actorId, targetDoc.id, true, "Policy violation", async () => {
    revokedCount += 1;
  });
  assert.equal(suspendOk.status, 200);
  assert.equal(suspendOk.suspended, true);
  assert.equal(suspendOk.canLoginAfter, false);
  assert.equal(revokedCount, 1);
  assert.equal(audits.at(-1).action, "suspend");

  // 5. Concurrent last-admin demotion/suspension is serialized so both cannot leave 0 active admins
  let activeAdminsCount = 2;
  const adminAId = new mongoose.Types.ObjectId();
  const adminBId = new mongoose.Types.ObjectId();
  const adminA = {
    _id: adminAId,
    id: adminAId.toHexString(),
    role: "admin",
    roles: ["admin"],
    suspended: false,
    toObject() { return { role: this.role, roles: this.roles, suspended: this.suspended }; },
  };
  const adminB = {
    _id: adminBId,
    id: adminBId.toHexString(),
    role: "admin",
    roles: ["admin"],
    suspended: false,
    toObject() { return { role: this.role, roles: this.roles, suspended: this.suspended }; },
  };
  findByIdMock1.mock.restore();
  countDocsMock1.mock.restore();
  countDocsMock1b.mock.restore();
  updateOneMock0.mock.restore();
  findOneAndUpdateMock0.mock.restore();
  const findByIdMock2 = t.mock.method(Account, "findById", async (lookupId) =>
    String(lookupId) === adminA.id ? adminA : adminB,
  );
  const countDocsMock2 = t.mock.method(Account, "countDocuments", async () => activeAdminsCount);
  const findOneAndUpdateMock2 = t.mock.method(Account, "findOneAndUpdate", async (filter, update) => {
    if (update?.$set?.roles && !update.$set.roles.includes("admin")) {
      activeAdminsCount -= 1;
    }
    return String(filter._id) === adminA.id ? adminA : adminB;
  });

  const [demoteA, demoteB] = await Promise.all([
    updateAccountRolesInternal(adminBId, adminA.id, ["student"], async () => {}),
    updateAccountRolesInternal(adminAId, adminB.id, ["student"], async () => {}),
  ]);
  assert.deepEqual([demoteA.status, demoteB.status].sort(), [200, 409]);
  assert.equal(activeAdminsCount, 1);
  findByIdMock2.mock.restore();
  countDocsMock2.mock.restore();
  findOneAndUpdateMock2.mock.restore();
  t.mock.reset();
});

test("mentor application enforces required fields while accepting omitted or empty optional fields", async (t) => {
  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  process.env.CV_STORAGE_DIR = mkdtempSync(join(tmpdir(), "devcraft-cv-req-"));
  const pdf = await PDFDocument.create();
  pdf.addPage();
  const validCv = Buffer.from(await pdf.save()).toString("base64");

  const { MentorApplication } = await import("./dist/models.js");
  const created = [];
  t.mock.method(MentorApplication, "exists", async () => null);
  t.mock.method(MentorApplication, "create", async (doc) => {
    const saved = { _id: "507f1f77bcf86cd799439022", ...doc };
    created.push(saved);
    return saved;
  });
  t.mock.method(AuthAuditLog, "create", async (doc) => doc);

  const app = express();
  app.use(express.json({ limit: "7mb" }));
  mentorRoutes(app, {
    origin: "http://localhost:5173",
    derive: async () => Buffer.alloc(64),
    resolveAuthenticatedAccount: async () => null,
    revokeSessions: async () => {},
    admin: (_req, _res, next) => next(),
  });

  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => server.close());
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const minimalPayload = {
    firstName: "Maya",
    lastName: "Mentor",
    contactNumber: "+94 77 123 4567",
    email: "maya.minimal@example.test",
    professionalTitle: "Staff Engineer",
    experience: 0,
    expertise: ["TypeScript"],
    terms: true,
    cv: validCv,
  };

  // 1. Omitted optional fields succeed
  const okRes = await fetch(`${baseUrl}/api/auth/mentor/apply`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(minimalPayload),
  });
  assert.equal(okRes.status, 201);
  assert.equal(created.length, 1);
  assert.equal(created[0].contactNumber, "+94 77 123 4567");

  // 2. Empty optional fields succeed
  const emptyOptRes = await fetch(`${baseUrl}/api/auth/mentor/apply`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...minimalPayload,
      email: "maya.emptyopt@example.test",
      organization: "",
      qualifications: "   ",
      biography: "",
      portfolio: "",
    }),
  });
  assert.equal(emptyOptRes.status, 201);

  // 3. Invalid required fields and invalid non-empty optional portfolio are rejected
  for (const bad of [
    { ...minimalPayload, contactNumber: "abc" },
    { ...minimalPayload, professionalTitle: "   " },
    { ...minimalPayload, experience: -1 },
    { ...minimalPayload, expertise: [] },
    { ...minimalPayload, portfolio: "javascript:alert(1)" },
  ]) {
    const res = await fetch(`${baseUrl}/api/auth/mentor/apply`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bad),
    });
    assert.equal(res.status, 400);
  }
});

test("student verification email includes OTP and /verify-email link with prefilled email and no OTP in URL", async (t) => {
  const prevEnv = {
    NODE_ENV: process.env.NODE_ENV,
    MAIL_TRANSPORT: process.env.MAIL_TRANSPORT,
    MAIL_FROM_EMAIL: process.env.MAIL_FROM_EMAIL,
    MAIL_FROM_NAME: process.env.MAIL_FROM_NAME,
    SMTP_HOST: process.env.SMTP_HOST,
    SMTP_PORT: process.env.SMTP_PORT,
    SMTP_USER: process.env.SMTP_USER,
    SMTP_PASSWORD: process.env.SMTP_PASSWORD,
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

  const sent = [];
  t.mock.method(nodemailer, "createTransport", () => ({
    sendMail: async (msg) => {
      sent.push(msg);
      return { messageId: "mock-student-verify" };
    },
  }));

  await sendStudentVerification("student@example.test", "739204", "http://localhost:5173");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to.address, "student@example.test");
  assert.equal(sent[0].subject, "Verify your DevCraft Student account");
  assert.match(sent[0].text, /http:\/\/localhost:5173\/verify-email\?email=student%40example\.test/);
  assert.match(sent[0].text, /Verification code: 739204/);
  assert.match(sent[0].html, /Verify email address/);
  assert.match(sent[0].html, /739204/);
  const urlMatch = sent[0].text.match(/https?:\/\/\S+/);
  assert.ok(urlMatch);
  assert.equal(urlMatch[0].includes("739204"), false);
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

test('student username validation, normalization, reserved rejection, and collision-safe auto-generation', async () => {
  const {
    allocateUniqueUsername,
    buildUsernameBase,
    normalizeUsernameInput,
    validateUsername,
  } = await import('./dist/username.js');

  assert.equal(normalizeUsernameInput('  anuMax  '), 'anuMax');
  assert.equal(normalizeUsernameInput('   '), undefined);

  const valid = validateUsername('  anuMax ');
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.equal(valid.username, 'anuMax');
    assert.equal(valid.normalized, 'anumax');
  }

  assert.equal(validateUsername('ab').ok, false);
  assert.equal(validateUsername('-leading').ok, false);
  assert.equal(validateUsername('trailing-').ok, false);
  assert.equal(validateUsername('bad--dash').ok, false);
  assert.equal(validateUsername('bad space').ok, false);
  assert.equal(validateUsername('admin').ok, false);
  assert.equal(validateUsername('support').ok, false);

  assert.equal(buildUsernameBase('Anushka Madhushan'), 'anushka-madhushan');
  assert.equal(buildUsernameBase('Élodie  O’Connor'), 'elodie-o-connor');

  const taken = new Set(['anushka-madhushan', 'anushka-madhushan-max']);
  const firstAlloc = await allocateUniqueUsername('Anushka Madhushan', async (c) => taken.has(c));
  assert.equal(firstAlloc, 'anushka-madhushan-hero');
  taken.add(firstAlloc);
  const secondAlloc = await allocateUniqueUsername('Anushka Madhushan', async (c) => taken.has(c));
  assert.notEqual(secondAlloc, firstAlloc);
  assert.equal(validateUsername(secondAlloc).ok, true);
});

test('invitation-based mentor onboarding, private CV storage, existing student linking, and legacy migration', async () => {
  const { mkdtempSync, existsSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createHash, randomBytes } = await import('node:crypto');
  const express = (await import('express')).default;
  const { MongoMemoryServer } = await import('mongodb-memory-server-core');
  const { PDFDocument } = await import('pdf-lib');

  const tempDir = mkdtempSync(join(tmpdir(), 'devcraft-mentor-inv-'));
  process.env.CV_STORAGE_DIR = join(tempDir, 'cvs');
  process.env.MAIL_TRANSPORT = 'file';
  process.env.DEV_MAIL_DIR = join(tempDir, 'mail');
  process.env.NODE_ENV = 'test';

  const mongod = await MongoMemoryServer.create({
    binary: {
      version: '7.0.24',
      downloadDir: 'D:\\workspace\\04_Development\\University_projects\\devcraft-debug-arena-backend\\.npm-cache\\mongodb-binaries',
    },
    instance: { dbName: 'devcraft_auth_test_inv' },
  });
  const uri = mongod.getUri('devcraft_auth_test_inv');

  const mongooseMod = (await import('mongoose')).default;
  const conn = await mongooseMod.connect(uri, { dbName: 'devcraft_auth_test_inv' });
  const { Account, AuthAuditLog, MentorApplication, MentorInvitation } = await import('./dist/models.js');
  const { mentorRoutes } = await import('./dist/mentor.js');
  const { migrateLegacyMentorApplications } = await import('./dist/migrate-legacy-mentors.js');

  await Promise.all([
    Account.init(),
    AuthAuditLog.init(),
    MentorApplication.init(),
    MentorInvitation.init(),
  ]);

  const adminAcc = await Account.create({
    email: 'admin.inv@example.test',
    fullName: 'Admin Inv',
    hash: 'salt:' + '00'.repeat(64),
    roles: ['admin'],
    emailVerified: true,
  });

  const existingStudent = await Account.create({
    email: 'student.link@example.test',
    username: 'student-link-user',
    fullName: 'Student Link',
    contactNumber: '+94771234567',
    hash: 'salt:' + '11'.repeat(64),
    roles: ['student'],
    emailVerified: true,
  });

  const app = express();
  app.use((req, res, next) =>
    req.path === '/api/auth/mentor/apply' ? next() : express.json({ limit: '4kb' })(req, res, next),
  );
  let currentBearerUser = null;
  mentorRoutes(app, {
    origin: 'https://localhost:5173',
    derive: async (pw, salt) => createHash('sha256').update(`${salt}:${pw}`).digest(),
    resolveAuthenticatedAccount: async () => currentBearerUser,
    revokeSessions: async (id) => {
      await Account.updateOne({ _id: id }, { $inc: { tokenEpoch: 1 } });
    },
    admin: (_req, res, next) => {
      res.locals.adminId = adminAcc._id;
      next();
    },
  });

  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const pdf = await PDFDocument.create();
    pdf.addPage([200, 200]);
    const pdfBase64 = Buffer.from(await pdf.save()).toString('base64');

    // 1. Application-only submission rejects password and creates NO Account
    const withPassword = await fetch(`${baseUrl}/api/auth/mentor/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        firstName: 'Maya',
        lastName: 'Mentor',
        contactNumber: '+94771234567',
        email: 'maya.new@example.test',
        professionalTitle: 'Staff Engineer',
        experience: 6,
        expertise: ['React', 'Node.js'],
        password: 'ShouldNotBeAccepted123!',
        terms: true,
        cv: pdfBase64,
      }),
    });
    assert.equal(withPassword.status, 400);

    const applyRes = await fetch(`${baseUrl}/api/auth/mentor/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        firstName: 'Maya',
        lastName: 'Mentor',
        contactNumber: '+94771234567',
        email: 'maya.new@example.test',
        professionalTitle: 'Staff Engineer',
        experience: 6,
        expertise: ['React', 'Node.js'],
        motivation: 'Love teaching MERN',
        terms: true,
        cv: pdfBase64,
      }),
    });
    assert.equal(applyRes.status, 201);
    const applyBody = await applyRes.json();
    assert.equal(applyBody.status, 'pending');
    assert.ok(applyBody.applicationRef.startsWith('MNT-'));
    assert.equal(await Account.exists({ email: 'maya.new@example.test' }), null);

    const appDoc = await MentorApplication.findOne({ emailNormalized: 'maya.new@example.test' }).lean();
    assert.ok(appDoc);
    assert.ok(existsSync(join(process.env.CV_STORAGE_DIR, appDoc.cvStorageKey)));

    // 2. Under review + Approval creates single MentorInvitation
    const reviewRes = await fetch(`${baseUrl}/api/auth/admin/mentors/${appDoc._id}/start-review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: 'Strong MERN portfolio' }),
    });
    assert.equal(reviewRes.status, 200);

    const approveRes = await fetch(`${baseUrl}/api/auth/admin/mentors/${appDoc._id}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approved' }),
    });
    assert.equal(approveRes.status, 200);
    const approveBody = await approveRes.json();
    assert.equal(approveBody.status, 'approved');
    assert.equal(approveBody.delivery, 'sent');

    // Duplicate approval returns 409
    const dupApprove = await fetch(`${baseUrl}/api/auth/admin/mentors/${appDoc._id}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approved' }),
    });
    assert.equal(dupApprove.status, 409);

    // 3. Retired OTP endpoint returns 410 and new Mentor invitation registration activates login without OTP
    const retiredOtp = await fetch(`${baseUrl}/api/auth/mentor/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'maya.new@example.test', code: '123456' }),
    });
    assert.equal(retiredOtp.status, 410);

    const newRegToken = randomBytes(32).toString('hex');
    await MentorInvitation.updateOne(
      { applicationId: appDoc._id },
      { $set: { tokenHash: createHash('sha256').update(newRegToken).digest('hex') } },
    );
    const newRegRes = await fetch(`${baseUrl}/api/auth/mentor/invitations/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: newRegToken,
        mode: 'register',
        password: 'CorrectHorse123!',
        confirmPassword: 'CorrectHorse123!',
        terms: true,
      }),
    });
    assert.equal(newRegRes.status, 201);
    const newMentorAcc = await Account.findOne({ email: 'maya.new@example.test' }).lean();
    assert.ok(newMentorAcc);
    assert.deepEqual(newMentorAcc.roles, ['mentor']);
    assert.equal(newMentorAcc.emailVerified, true);
    const { canLogin: canMentorLogin } = await import('./dist/models.js');
    assert.equal(canMentorLogin(newMentorAcc), true);
    assert.equal(tokenScopeForRoles(resolveAccountRoles(newMentorAcc)), '');

    // 4. Existing Student applies & links Mentor role while preserving ID, username, and Student role
    const stuApply = await fetch(`${baseUrl}/api/auth/mentor/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        firstName: 'Student',
        lastName: 'Link',
        contactNumber: '+94771234567',
        email: 'student.link@example.test',
        professionalTitle: 'Senior Dev',
        experience: 4,
        expertise: ['TypeScript'],
        terms: true,
        cv: pdfBase64,
      }),
    });
    assert.equal(stuApply.status, 201);
    const stuAppDoc = await MentorApplication.findOne({ emailNormalized: 'student.link@example.test' }).lean();
    await fetch(`${baseUrl}/api/auth/admin/mentors/${stuAppDoc._id}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approved' }),
    });

    // Inject known token for deterministic link test
    const linkToken = randomBytes(32).toString('hex');
    const linkHash = createHash('sha256').update(linkToken).digest('hex');
    await MentorInvitation.updateOne(
      { applicationId: stuAppDoc._id },
      { $set: { tokenHash: linkHash } },
    );

    const valRes = await fetch(`${baseUrl}/api/auth/mentor/invitations/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: linkToken }),
    });
    assert.equal(valRes.status, 200);
    const valBody = await valRes.json();
    assert.equal(valBody.valid, true);

    currentBearerUser = existingStudent;
    const linkRes = await fetch(`${baseUrl}/api/auth/mentor/invitations/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: linkToken, mode: 'link' }),
    });
    assert.equal(linkRes.status, 200);
    const linkedAcc = await Account.findOne({ _id: existingStudent._id }).lean();
    assert.equal(String(linkedAcc._id), String(existingStudent._id));
    assert.equal(linkedAcc.username, 'student-link-user');
    assert.deepEqual(linkedAcc.roles, ['student', 'mentor']);
    assert.equal(linkedAcc.roleVersion, 1);

    // Atomic single-role mutation & stale roleVersion conflict protection
    const { mutateAccountRoleInternal } = await import('./dist/auth-lifecycle.js');
    const staleAttempt = await mutateAccountRoleInternal(
      adminAcc._id,
      String(existingStudent._id),
      'admin',
      'grant',
      async () => {},
      0, // stale version before link incremented roleVersion to 1
    );
    assert.equal(staleAttempt.status, 409);

    const grantAdmin = await mutateAccountRoleInternal(
      adminAcc._id,
      String(existingStudent._id),
      'admin',
      'grant',
      async () => {},
      1,
    );
    assert.equal(grantAdmin.status, 200);
    assert.deepEqual(grantAdmin.roles, ['student', 'mentor', 'admin']);
    assert.equal(grantAdmin.roleVersion, 2);

    const revokeStudent = await mutateAccountRoleInternal(
      adminAcc._id,
      String(existingStudent._id),
      'student',
      'revoke',
      async () => {},
      2,
    );
    assert.equal(revokeStudent.status, 200);
    assert.deepEqual(revokeStudent.roles, ['mentor', 'admin']);

    // Reusing consumed invitation fails
    const reuseRes = await fetch(`${baseUrl}/api/auth/mentor/invitations/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: linkToken, mode: 'link' }),
    });
    assert.equal(reuseRes.status, 400);

    // 5. Fragment-based email links (no ?token= query parameter)
    const { mkdtemp, readdir, readFile, rm } = await import('node:fs/promises');
    const mailDir = await mkdtemp(join(tmpdir(), 'devcraft-fragment-mail-'));
    const prevMailTransport = process.env.MAIL_TRANSPORT;
    const prevDevMailDir = process.env.DEV_MAIL_DIR;
    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'development';
    process.env.MAIL_TRANSPORT = 'file';
    process.env.DEV_MAIL_DIR = mailDir;
    try {
      const { sendMentorInvitation, sendPasswordReset } = await import('./dist/mail.js');
      await sendMentorInvitation('frag.mentor@example.test', linkToken, 'http://localhost:5173', 72);
      await sendPasswordReset('frag.reset@example.test', linkToken, 'http://localhost:5173');
      const files = await readdir(mailDir);
      assert.equal(files.length, 2);
      const bodies = await Promise.all(files.map((f) => readFile(join(mailDir, f), 'utf8')));
      for (const rawBody of bodies) {
        const body = rawBody.replace(/=\r?\n/g, '').replace(/=3D/g, '=');
        assert.ok(body.includes(`#token=${linkToken}`), 'Email link must use URL fragment #token=');
        assert.ok(!body.includes(`?token=${linkToken}`), 'Email link must not expose ?token= query parameter');
      }
    } finally {
      process.env.MAIL_TRANSPORT = prevMailTransport;
      process.env.DEV_MAIL_DIR = prevDevMailDir;
      process.env.NODE_ENV = prevNodeEnv;
      await rm(mailDir, { recursive: true, force: true });
    }

    // 6. Legacy migration dry-run, replacement invitation issuance, and idempotent apply
    const migDry = await migrateLegacyMentorApplications({ apply: false });
    assert.equal(migDry.dryRun, true);
    assert.equal(migDry.created, 0);

    const legacy = await Account.create({
      email: 'legacy.approved@example.test',
      fullName: 'Legacy Approved Mentor',
      hash: 'legacy-salt:' + '11'.repeat(64),
      roles: ['mentor'],
      emailVerified: true,
      application: {
        status: 'approved',
        firstName: 'Legacy',
        lastName: 'Approved Mentor',
        professionalTitle: 'Legacy Mentor',
        submittedAt: new Date(),
        verifiedAt: new Date(),
      },
    });
    const migrationMailDir = await mkdtemp(join(tmpdir(), 'devcraft-legacy-mail-'));
    const previousMigrationMailDir = process.env.DEV_MAIL_DIR;
    process.env.MAIL_TRANSPORT = 'file';
    process.env.DEV_MAIL_DIR = migrationMailDir;
    try {
      const migApply = await migrateLegacyMentorApplications({ apply: true, origin: 'http://localhost:5173' });
      assert.equal(migApply.created, 1);
      assert.equal(migApply.invitationsCreated, 1);
      assert.equal(migApply.invitationsSent, 1);
      const migrated = await MentorApplication.findOne({ legacyAccountId: legacy._id });
      assert.ok(migrated);
      const replacement = await MentorInvitation.findOne({ applicationId: migrated._id });
      assert.equal(replacement.status, 'sent');
      const migrationFiles = await readdir(migrationMailDir);
      assert.equal(migrationFiles.length, 1);
      const migrationMail = (await readFile(join(migrationMailDir, migrationFiles[0]), 'utf8')).replace(/=\r?\n/g, '').replace(/=3D/g, '=');
      const tokenMatch = migrationMail.match(/#token=([0-9a-f]{64})/i);
      assert.ok(tokenMatch, 'migration email must contain a replacement invitation token');
      const validationRes = await fetch(`${baseUrl}/api/auth/mentor/invitations/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: tokenMatch[1] }),
      });
      assert.equal(validationRes.status, 200);
      const migAgain = await migrateLegacyMentorApplications({ apply: true, origin: 'http://localhost:5173' });
      assert.equal(migAgain.created, 0);
      assert.equal(migAgain.invitationsCreated, 0);
    } finally {
      process.env.DEV_MAIL_DIR = previousMigrationMailDir;
      await rm(migrationMailDir, { recursive: true, force: true });
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await conn.disconnect();
    await mongod.stop();
  }
});
