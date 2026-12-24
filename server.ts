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
import { Account, canLogin } from "./models.js";
import { mentorRoutes } from "./mentor.js";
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
    expires: { type: Date, required: true, expires: 0 },
  }),
);
try {
  await Promise.all([Account.init(), Session.init()]);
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
  (req, res, next) => req.path === "/mentor/apply" ? next() : express.json({ limit: "4kb" })(req, res, next),
);
function refreshCookie(req: express.Request) {
  return (
    req.headers.cookie
      ?.split(/;\s*/)
      .find((part) => part.startsWith(cookie + "="))
      ?.slice(cookie.length + 1) ?? ""
  );
}
type User = { id: string; email: string; fullName: string; role?: string | null };
function profile(user: User) {
  return {
    subject: user.id,
    email: user.email,
    fullName: user.fullName,
    role: user.role ?? "student",
  };
}
async function respond(
  res: express.Response,
  user: User,
  token: string,
  expires: Date,
) {
  const accessToken = await new SignJWT({
    roles: [user.role ?? "student"],
    scope: (user.role ?? "student") === "student" ? "arena:play" : "",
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
            ...(action === "register" ? ["fullName", "contactNumber"] : []),
          ].includes(k),
      )
    ) {
      res.sendStatus(400);
      return;
    }
    let user;
    if (action === "register") {
      if (
        (req.body.contactNumber !== undefined &&
          (typeof req.body.contactNumber !== "string" ||
            req.body.contactNumber.length > 32)) ||
        password.length < 12 ||
        typeof fullName !== "string" ||
        !fullName.trim() ||
        fullName.length > 120
      ) {
        res.sendStatus(400);
        return;
      }
      const salt = randomBytes(16).toString("hex");
      const key = await derive(password, salt);
      user = await Account.create({
        email,
        contactNumber: req.body.contactNumber,
        fullName: fullName.trim(),
        hash: salt + ":" + key.toString("hex"),
      });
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
      res.status(403).json({ error: "Mentor application is " + user.application?.status + ".",
        status: user.application?.status, reason: user.application?.rejectionReason });
      return;
    }
    const token = randomBytes(32).toString("hex");
    const expires = new Date(Date.now() + 7 * 86400000);
    await Session.create({ account: user._id, digest: digest(token), expires });
    await respond(res, user, token, expires);
  });
}
app.post("/api/auth/refresh", async (req, res) => {
  const token = randomBytes(32).toString("hex");
  const session = await Session.findOneAndUpdate(
    { digest: digest(refreshCookie(req)), expires: { $gt: new Date() } },
    { $set: { digest: digest(token) } },
  );
  const user = session && (await Account.findById(session.account));
  if (!user || !session || !canLogin(user)) {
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
mentorRoutes(app, { origin, derive, admin: async (req, res, next) => {
  try {
    const token = /^Bearer (\S+)$/.exec(req.get("Authorization") ?? "")?.[1] ?? "";
    const { payload } = await jwtVerify(token, publicKey, { issuer, audience,
      algorithms: ["RS256"], requiredClaims: ["sub", "exp", "iat"] });
    if (!mongoose.isValidObjectId(payload.sub)) { res.sendStatus(401); return; }
    const user = await Account.findById(payload.sub);
    if (!user || user.role !== "admin") { res.sendStatus(403); return; }
    res.locals.adminId = user._id;
    next();
  } catch { res.sendStatus(401); }
} });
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
