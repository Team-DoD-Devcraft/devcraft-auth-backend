import "dotenv/config";
import https from "node:https";
import { readFileSync } from "node:fs";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from "node:crypto";
import express from "express";
import { Account, AuthAuditLog, canLogin, MentorApplication, MentorInvitation } from "./models.js";
import { mentorRoutes } from "./mentor.js";
import { sendPasswordReset, sendStudentVerification } from "./mail.js";
import {
  issuePasswordResetToken,
  issueStudentVerificationCode,
  mutateAccountRoleInternal,
  purposeScopedDigest,
  safeHexEqual,
  setAccountSuspensionInternal,
  updateAccountRolesInternal,
} from "./auth-lifecycle.js";
import { hasRole, primaryRole, resolveAccountRoles, tokenScopeForRoles } from "./roles.js";
import {
  allocateUniqueUsername,
  normalizeUsernameInput,
  validateUsername,
} from "./username.js";
import cors from "cors";
import { rateLimit } from "express-rate-limit";
import mongoose from "mongoose";
import { authDatabaseName } from "./auth-database.js";
import { SignJWT, jwtVerify, calculateJwkThumbprint } from "jose";

function setting(name: string) {
  const value = process.env[name];
  if (!value) throw new Error("Missing " + name);
  return value;
}
const issuer = setting("AUTH_ISSUER");
const audience = setting("AUTH_AUDIENCE");
const origin = setting("FRONTEND_ORIGIN");
if (
  new URL(issuer).protocol !== "https:" ||
  new URL(origin).origin !== origin ||
  (!origin.startsWith("https://") &&
    !(
      process.env.NODE_ENV !== "production" &&
      new URL(origin).hostname === "localhost"
    ))
) {
  throw new Error("Invalid HTTPS issuer or frontend origin");
}
const privateKey = createPrivateKey(
  readFileSync(setting("JWT_PRIVATE_KEY_FILE")),
);
if (
  privateKey.asymmetricKeyType !== "rsa" ||
  (privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048
)
  throw new Error("RSA key required");
const publicKey = createPublicKey(privateKey);
const jwk = publicKey.export({ format: "jwk" });
const kid = await calculateJwkThumbprint(jwk);
const uri = setting("MONGODB_URI");
const dbName = authDatabaseName(uri, process.env.NODE_ENV);
try {
  await mongoose.connect(uri, { dbName, serverSelectionTimeoutMS: 10000 });
} catch {
  throw new Error("Cannot connect to the central authentication database.");
}
const Session = mongoose.model(
  "Session",
  new mongoose.Schema({
    digest: { type: String, required: true, unique: true },
    account: { type: mongoose.Schema.Types.ObjectId, required: true },
    accountEpoch: { type: Number, default: 0 },
    expires: { type: Date, required: true, expires: 0 },
  }),
);
try {
  await Promise.all([
    Account.init(),
    Session.init(),
    AuthAuditLog.init(),
    MentorApplication.init(),
    MentorInvitation.init(),
  ]);
} catch {
  throw new Error("Cannot initialize the central authentication database.");
}
async function derive(password: string, salt: string) {
  return new Promise<Buffer>((resolve, reject) =>
    scrypt(
      password,
      salt,
      64,
      { N: 131072, r: 8, p: 1, maxmem: 160 * 1024 * 1024 },
      (err, key) => (err ? reject(err) : resolve(key)),
    ),
  );
}
const digest = (token: string) =>
  createHash("sha256").update(token).digest("hex");
const cookie = "__Host-devcraft_refresh";
const options = {
  httpOnly: true,
  secure: true,
  sameSite: "strict" as const,
  path: "/",
};
const app = express();
app.disable("x-powered-by");
app.use(cors({ origin, credentials: true }));
app.get("/.well-known/jwks.json", (_req, res) =>
  res.json({ keys: [{ ...jwk, kid, alg: "RS256", use: "sig" }] }),
);
app.get("/api/auth/health", (_req, res) => {
  res.set("Cache-Control", "no-store").json({ status: "ok" });
});
app.get("/api/auth/ready", (_req, res) => {
  const ready = mongoose.connection.readyState === 1;
  res.set("Cache-Control", "no-store").status(ready ? 200 : 503).json({ status: ready ? "ready" : "unavailable" });
});
app.use(
  "/api/auth",
  rateLimit({ windowMs: 60000, limit: 40 }),
  (req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (
      req.method === "POST" &&
      (req.headers.origin !== origin ||
        req.get("X-DevCraft-Request") !== "1" ||
        !req.is("application/json"))
    ) {
      res.sendStatus(403);
      return;
    }
    next();
  },
  (req, res, next) =>
    req.path === "/mentor/apply" || req.path === "/mentor-applications"
      ? next()
      : express.json({ limit: "4kb" })(req, res, next),
);
function refreshCookie(req: express.Request) {
  return (
    req.headers.cookie
      ?.split(/;\s*/)
      .find((part) => part.startsWith(cookie + "="))
      ?.slice(cookie.length + 1) ?? ""
  );
}
type User = {
  id: string;
  email: string;
  fullName: string;
  username?: string | null;
  role?: unknown;
  roles?: unknown;
  suspended?: boolean | null;
};
function profile(user: User) {
  const roles = resolveAccountRoles(user);
  return {
    subject: user.id,
    email: user.email,
    fullName: user.fullName,
    ...(user.username ? { username: user.username } : {}),
    role: primaryRole(roles),
    roles,
  };
}
async function respond(
  res: express.Response,
  user: User,
  token: string,
  expires: Date,
) {
  const roles = resolveAccountRoles(user);
  const accessToken = await new SignJWT({
    roles,
    scope: tokenScopeForRoles(roles),
    ...(user.username ? { username: user.username } : {}),
  })
    .setProtectedHeader({ alg: "RS256", kid })
    .setSubject(user.id)
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);
  res
    .cookie(cookie, token, { ...options, expires })
    .json({ accessToken, user: profile(user) });
}
for (const action of ["register", "login"]) {
  app.post("/api/auth/" + action, async (req, res) => {
    const { email: raw, password, fullName } = req.body ?? {};
    const email = typeof raw === "string" ? raw.trim().toLowerCase() : "";
    if (
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      email.length > 254 ||
      typeof password !== "string" ||
      password.length > 256 ||
      !password.length ||
      Object.keys(req.body).some(
        (k) =>
          ![
            "email",
            "password",
            ...(action === "register"
              ? ["fullName", "contactNumber", "username", "confirmPassword", "terms"]
              : []),
          ].includes(k),
      )
    ) {
      res.sendStatus(400);
      return;
    }
    let user;
    if (action === "register") {
      const phone = typeof req.body.contactNumber === "string" ? req.body.contactNumber.trim() : "";
      if (
        !phone ||
        phone.length > 32 ||
        !/^\+?[0-9\s()-]{7,32}$/.test(phone) ||
        (phone.match(/\d/g)?.length ?? 0) < 7 ||
        password.length < 12 ||
        typeof fullName !== "string" ||
        !fullName.trim() ||
        fullName.length > 120 ||
        req.body.confirmPassword !== password ||
        req.body.terms !== true
      ) {
        res.status(400).json({ error: "Check all required fields, matching passwords (12-256 characters), contact number, and terms acceptance." });
        return;
      }
      const salt = randomBytes(16).toString("hex");
      const key = await derive(password, salt);
      const rawUsername = req.body.username;
      if (rawUsername !== undefined && typeof rawUsername !== "string") {
        res.status(400).json({ error: "Username must be a string." });
        return;
      }
      const normalizedCustom = normalizeUsernameInput(rawUsername);
      const termsAcceptedAt = new Date();
      if (normalizedCustom !== undefined) {
        const check = validateUsername(normalizedCustom);
        if (!check.ok) {
          res.status(400).json({ error: check.error });
          return;
        }
        const existingUsername = await Account.exists({
          $or: [
            { usernameNormalized: check.normalized },
            { username: check.normalized },
            { username: check.username },
          ],
        });
        if (existingUsername) {
          res.status(409).json({ error: "That username is already taken." });
          return;
        }
        try {
          user = await Account.create({
            email,
            username: check.username,
            usernameNormalized: check.normalized,
            contactNumber: phone,
            fullName: fullName.trim(),
            hash: salt + ":" + key.toString("hex"),
            role: "student",
            roles: ["student"],
            emailVerified: false,
            termsAcceptedAt,
            privacyNoticeVersion: "2026-12",
          });
        } catch (err) {
          const mongoErr = err as { code?: number; keyPattern?: Record<string, unknown> };
          if (mongoErr?.code === 11000 && (mongoErr.keyPattern?.username || mongoErr.keyPattern?.usernameNormalized)) {
            res.status(409).json({ error: "That username is already taken." });
            return;
          }
          throw err;
        }
      } else {
        for (let attemptIdx = 0; attemptIdx < 5; attemptIdx++) {
          const generatedUsername = await allocateUniqueUsername(fullName.trim(), async (candidate) =>
            Boolean(await Account.exists({
              $or: [{ usernameNormalized: candidate.toLowerCase() }, { username: candidate }],
            })),
          );
          try {
            user = await Account.create({
              email,
              username: generatedUsername,
              usernameNormalized: generatedUsername.toLowerCase(),
              contactNumber: phone,
              fullName: fullName.trim(),
              hash: salt + ":" + key.toString("hex"),
              role: "student",
              roles: ["student"],
              emailVerified: false,
              termsAcceptedAt,
              privacyNoticeVersion: "2026-12",
            });
            break;
          } catch (err) {
            const mongoErr = err as { code?: number; keyPattern?: Record<string, unknown> };
            if (mongoErr?.code === 11000 && (mongoErr.keyPattern?.username || mongoErr.keyPattern?.usernameNormalized) && attemptIdx < 4) {
              continue;
            }
            throw err;
          }
        }
        if (!user) {
          res.status(409).json({ error: "Unable to allocate a unique username. Please try again." });
          return;
        }
      }
      let delivery: "sent" | "failed" | "limited" = "failed";
      try {
        delivery = await issueStudentVerificationCode(user.id, origin, sendStudentVerification);
      } catch {
        delivery = "failed";
      }
      res.status(201).json({ status: "pending_verification", email, delivery });
      return;
    } else {
      user = await Account.findOne({ email }).select("+hash");
      const [salt, hex] = user?.hash?.split(":") ?? [
        "missing-account",
        "00".repeat(64),
      ];
      const key = await derive(password, salt);
      if (!timingSafeEqual(key, Buffer.from(hex, "hex")) || !user) {
        res.sendStatus(401);
        return;
      }
    }
    if (!canLogin(user)) {
      if (user.suspended) {
        res.status(403).json({ error: "Account is suspended.", status: "suspended" });
        return;
      }
      const roles = (() => {
        try { return resolveAccountRoles(user); } catch { return []; }
      })();
      if (!roles.length) {
        res.status(403).json({ error: "Account has no active role.", status: "no_role" });
        return;
      }
      if (user.application?.status) {
        res.status(403).json({
          error: "Mentor application is " + user.application.status + ".",
          status: user.application.status,
          reason: user.application.rejectionReason,
        });
        return;
      }
      if (user.emailVerified === false) {
        res.status(403).json({ error: "Verify your email address before logging in.", status: "unverified" });
        return;
      }
      res.status(403).json({ error: "Account is not active.", status: "inactive" });
      return;
    }
    const token = randomBytes(32).toString("hex");
    const expires = new Date(Date.now() + 7 * 86400000);
    const loginEpoch = user.tokenEpoch ?? 0;
    await Session.create({ account: user._id, accountEpoch: loginEpoch, digest: digest(token), expires });
    const latest = await Account.findById(user._id);
    if (!latest || !canLogin(latest) || (latest.tokenEpoch ?? 0) !== loginEpoch) {
      await Session.deleteOne({ digest: digest(token) });
      res.sendStatus(401);
      return;
    }
    await respond(res, latest, token, expires);
  });
}
app.post("/api/auth/verify-email", async (req, res) => {
  const b = req.body ?? {};
  const email = typeof b.email === "string" ? b.email.trim().toLowerCase() : "";
  const code = b.code;
  if (
    Object.keys(b).some((k) => !["email", "code"].includes(k)) ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    email.length > 254 ||
    typeof code !== "string" ||
    !/^\d{6}$/.test(code)
  ) {
    res.status(400).json({ error: "Enter a valid email address and six-digit code." });
    return;
  }
  const now = new Date();
  const user = await Account.findOneAndUpdate(
    {
      email,
      emailVerified: false,
      suspended: { $ne: true },
      $or: [{ roles: "student" }, { role: "student" }],
      "studentVerification.otpExpires": { $gt: now },
      "studentVerification.otpAttempts": { $lt: 5 },
      "studentVerification.delivery": "sent",
    },
    { $inc: { "studentVerification.otpAttempts": 1 } },
  ).select("+studentVerification.otpDigest");
  const expectedDigest = user ? purposeScopedDigest("student-verify", user.id, code) : "";
  if (!user || !user.studentVerification?.otpDigest || !safeHexEqual(user.studentVerification.otpDigest, expectedDigest)) {
    res.status(400).json({ error: "Code is invalid, expired or exhausted. Request another code if needed." });
    return;
  }
  const result = await Account.updateOne(
    {
      _id: user._id,
      emailVerified: false,
      suspended: { $ne: true },
      "studentVerification.otpDigest": user.studentVerification.otpDigest,
      "studentVerification.otpExpires": { $gt: now },
    },
    {
      $set: { emailVerified: true, "studentVerification.otpAttempts": 0 },
      $unset: { "studentVerification.otpDigest": 1, "studentVerification.otpExpires": 1 },
    },
  );
  if (!result.modifiedCount) {
    res.status(400).json({ error: "Code has already been used or replaced." });
    return;
  }
  res.json({ status: "active" });
});
app.post("/api/auth/resend-verification", async (req, res) => {
  const b = req.body ?? {};
  const email = typeof b.email === "string" ? b.email.trim().toLowerCase() : "";
  if (
    Object.keys(b).some((k) => k !== "email") ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    email.length > 254
  ) {
    res.status(400).json({ error: "Enter a valid email address." });
    return;
  }
  const user = await Account.findOne({
    email,
    emailVerified: false,
    suspended: { $ne: true },
    $or: [{ roles: "student" }, { role: "student" }],
  });
  if (user) {
    try {
      await issueStudentVerificationCode(user.id, origin, sendStudentVerification);
    } catch {
      // Generic response prevents account enumeration.
    }
  }
  res.status(202).json({
    message: "If your account is pending verification and eligible, a code will arrive shortly. Wait at least 60 seconds; at most five emails per hour.",
  });
});
app.post("/api/auth/forgot-password", async (req, res) => {
  const b = req.body ?? {};
  const email = typeof b.email === "string" ? b.email.trim().toLowerCase() : "";
  if (
    Object.keys(b).some((k) => k !== "email") ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    email.length > 254
  ) {
    res.status(400).json({ error: "Enter a valid email address." });
    return;
  }
  const user = await Account.findOne({ email, suspended: { $ne: true } });
  if (user) {
    try {
      await issuePasswordResetToken(user.id, origin, sendPasswordReset);
    } catch {
      // Generic response prevents account enumeration.
    }
  }
  res.status(202).json({
    message: "If an eligible account exists for that email, password reset instructions will arrive shortly.",
  });
});
app.post("/api/auth/reset-password", async (req, res) => {
  const b = req.body ?? {};
  const email = typeof b.email === "string" ? b.email.trim().toLowerCase() : "";
  const token = b.token;
  const password = b.password;
  if (
    Object.keys(b).some((k) => !["email", "token", "password"].includes(k)) ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    email.length > 254 ||
    typeof token !== "string" ||
    !/^[0-9a-f]{64}$/i.test(token) ||
    typeof password !== "string" ||
    password.length < 12 ||
    password.length > 256
  ) {
    res.status(400).json({ error: "Check your email, reset token, and password (12-256 characters)." });
    return;
  }
  const now = new Date();
  const user = await Account.findOne({
    email,
    suspended: { $ne: true },
    "passwordReset.tokenExpires": { $gt: now },
    "passwordReset.delivery": "sent",
  }).select("+passwordReset.tokenDigest");
  const expectedDigest = user ? purposeScopedDigest("password-reset", user.id, token) : "";
  if (!user || !user.passwordReset?.tokenDigest || !safeHexEqual(user.passwordReset.tokenDigest, expectedDigest)) {
    res.status(400).json({ error: "Reset token is invalid or expired." });
    return;
  }
  const salt = randomBytes(16).toString("hex");
  const key = await derive(password, salt);
  const updated = await Account.findOneAndUpdate(
    {
      _id: user._id,
      suspended: { $ne: true },
      "passwordReset.tokenDigest": user.passwordReset.tokenDigest,
      "passwordReset.tokenExpires": { $gt: now },
    },
    {
      $set: { hash: salt + ":" + key.toString("hex") },
      $inc: { tokenEpoch: 1 },
      $unset: { "passwordReset.tokenDigest": 1, "passwordReset.tokenExpires": 1 },
    },
  );
  if (!updated) {
    res.status(400).json({ error: "Reset token has already been used or expired." });
    return;
  }
  await Session.deleteMany({ account: user._id });
  res.json({ status: "password_reset" });
});
app.post("/api/auth/refresh", async (req, res) => {
  const token = randomBytes(32).toString("hex");
  const session = await Session.findOneAndUpdate(
    { digest: digest(refreshCookie(req)), expires: { $gt: new Date() } },
    { $set: { digest: digest(token) } },
  );
  const user = session && (await Account.findById(session.account));
  if (!user || !session || !canLogin(user) || (user.tokenEpoch ?? 0) !== (session.accountEpoch ?? 0)) {
    if (session) {
      await Session.deleteOne({ _id: session._id });
    }
    res.sendStatus(401);
    return;
  }
  await respond(res, user, token, session.expires);
});
app.post("/api/auth/logout", async (req, res) => {
  await Session.deleteOne({ digest: digest(refreshCookie(req)) });
  res.clearCookie(cookie, options).sendStatus(204);
});
app.get("/api/auth/me", async (req, res) => {
  let sub;
  try {
    const token =
      /^Bearer (\S+)$/.exec(req.get("Authorization") ?? "")?.[1] ?? "";
    sub = (
      await jwtVerify(token, publicKey, {
        issuer,
        audience,
        algorithms: ["RS256"],
        requiredClaims: ["sub", "exp", "iat"],
      })
    ).payload.sub;
  } catch {
    res.sendStatus(401);
    return;
  }
  const user = await Account.findById(sub);
  if (!user || !canLogin(user)) {
    res.sendStatus(401);
    return;
  }
  res.json({ user: profile(user) });
});
async function revokeSessionsForAccount(accountId: mongoose.Types.ObjectId) {
  await Account.updateOne({ _id: accountId }, { $inc: { tokenEpoch: 1 } });
  await Session.deleteMany({ account: accountId });
}

async function resolveBearerAccount(req: express.Request) {
  const token = /^Bearer (\S+)$/.exec(req.get("Authorization") ?? "")?.[1] ?? "";
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, publicKey, {
      issuer,
      audience,
      algorithms: ["RS256"],
      requiredClaims: ["sub", "exp", "iat"],
    });
    if (!mongoose.isValidObjectId(payload.sub)) return null;
    const user = await Account.findById(payload.sub);
    if (!user || !canLogin(user)) return null;
    return user;
  } catch {
    return null;
  }
}

mentorRoutes(app, {
  origin,
  derive,
  resolveAuthenticatedAccount: resolveBearerAccount,
  revokeSessions: revokeSessionsForAccount,
  admin: async (req, res, next) => {
    const user = await resolveBearerAccount(req);
    if (!user) { res.sendStatus(401); return; }
    if (!hasRole(user, "admin")) { res.sendStatus(403); return; }
    res.locals.adminId = user._id;
    next();
  },
});

app.get("/api/auth/admin/accounts", async (req, res) => {
  const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 120) : "";
  const status = typeof req.query.status === "string" ? req.query.status : "";
  if (status && !["active", "suspended"].includes(status)) {
    res.sendStatus(400);
    return;
  }
  const filter: Record<string, unknown> = {};
  if (status === "suspended") filter.suspended = true;
  if (status === "active") filter.suspended = { $ne: true };
  if (search) {
    const regex = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    filter.$or = [
      { email: { $regex: regex, $options: "i" } },
      { fullName: { $regex: regex, $options: "i" } },
      { username: { $regex: regex, $options: "i" } },
    ];
  }
  const page = Math.max(0, Math.min(100000, Number(req.query.page) || 0));
  const [accounts, total] = await Promise.all([
    Account.find(filter)
      .select({ email: 1, fullName: 1, username: 1, role: 1, roles: 1, roleVersion: 1, suspended: 1, suspendedAt: 1, suspendedReason: 1, emailVerified: 1 })
      .sort({ _id: -1 })
      .skip(Math.floor(page) * 25)
      .limit(25)
      .lean(),
    Account.countDocuments(filter),
  ]);
  res.json({
    accounts: accounts.map((a) => {
      let roles: string[] = [];
      try { roles = resolveAccountRoles(a); } catch { roles = []; }
      return {
        subject: String(a._id),
        email: a.email,
        fullName: a.fullName,
        username: a.username ?? null,
        roles,
        roleVersion: a.roleVersion ?? 0,
        suspended: Boolean(a.suspended),
        suspendedAt: a.suspendedAt ?? null,
        suspendedReason: a.suspendedReason ?? null,
        emailVerified: a.emailVerified !== false,
      };
    }),
    total,
  });
});

app.post("/api/auth/admin/accounts/:id/suspend", async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) { res.sendStatus(404); return; }
  const { suspended, reason } = req.body ?? {};
  if (typeof suspended !== "boolean" || (reason !== undefined && (typeof reason !== "string" || reason.length > 500))) {
    res.status(400).json({ error: "Provide a boolean suspended flag and optional reason (max 500 characters)." });
    return;
  }
  const result = await setAccountSuspensionInternal(
    res.locals.adminId as mongoose.Types.ObjectId,
    req.params.id,
    suspended,
    typeof reason === "string" ? reason.trim() : undefined,
    revokeSessionsForAccount,
  );
  if (result.status === 404) { res.sendStatus(404); return; }
  if (result.status === 409) { res.status(409).json({ error: result.error }); return; }
  res.json(result);
});

app.post("/api/auth/admin/accounts/:id/roles", async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) { res.sendStatus(404); return; }
  const target = await Account.findById(req.params.id);
  if (!target) { res.sendStatus(404); return; }
  const body = req.body ?? {};
  const rawExpectedVersion = body.expectedRoleVersion;
  let expectedRoleVersion: number | undefined;
  if (rawExpectedVersion !== undefined) {
    if (!Number.isSafeInteger(rawExpectedVersion) || rawExpectedVersion < 0) {
      res.status(400).json({ error: "Invalid expectedRoleVersion." });
      return;
    }
    expectedRoleVersion = rawExpectedVersion;
  }

  if (typeof body.role === "string" && (body.action === "grant" || body.action === "revoke")) {
    try {
      const result = await mutateAccountRoleInternal(
        res.locals.adminId as mongoose.Types.ObjectId,
        req.params.id,
        body.role,
        body.action,
        revokeSessionsForAccount,
        expectedRoleVersion,
      );
      if (result.status === 404) { res.sendStatus(404); return; }
      if (result.status === 409) { res.status(409).json({ error: result.error }); return; }
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Invalid role mutation." });
    }
    return;
  }

  const rawRoles = body.roles;
  if (!Array.isArray(rawRoles)) {
    res.status(400).json({ error: "Provide a role mutation ({ role, action }) or roles array." });
    return;
  }
  // Prevent bypassing the Mentor approval and invitation workflow via Admin role-management.
  const currentlyMentor = hasRole(target, "mentor");
  if (rawRoles.includes("mentor") && !currentlyMentor) {
    res.status(409).json({
      error: "Mentor role can only be granted through an approved Mentor application and invitation.",
    });
    return;
  }
  try {
    const result = await updateAccountRolesInternal(
      res.locals.adminId as mongoose.Types.ObjectId,
      req.params.id,
      rawRoles,
      revokeSessionsForAccount,
      expectedRoleVersion,
    );
    if (result.status === 404) { res.sendStatus(404); return; }
    if (result.status === 409) { res.status(409).json({ error: result.error }); return; }
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Invalid roles." });
  }
});
app.use(
  (
    err: { code?: number; status?: number },
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction,
  ) => {
    res.sendStatus(
      err.code === 11000
        ? 409
        : err.status === 400
          ? 400
          : err.status === 413
            ? 413
            : 500,
    );
  },
);
https
  .createServer(
    {
      key: readFileSync(setting("TLS_KEY_FILE")),
      cert: readFileSync(setting("TLS_CERT_FILE")),
    },
    app,
  )
  .listen(Number(process.env.PORT ?? 5006));
