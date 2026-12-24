import express from "express";
import { createHmac, randomInt, randomBytes } from "node:crypto";
import mongoose from "mongoose";
import { PDFDocument } from "pdf-lib";
import { Account } from "./models.js";
import { sendVerification } from "./mail.js";

const statuses = ["pending", "approved", "rejected", "active"];
const emailOf = (value: unknown) => typeof value === "string" ? value.trim().toLowerCase() : "";
const fail = (res: express.Response, status: number, error: string) => { res.status(status).json({ error }); };
function otpDigest(id: string, code: string) {
  const secret = process.env.OTP_SECRET;
  if (!secret || secret.length < 32) throw new Error("OTP_SECRET must contain at least 32 characters");
  return createHmac("sha256", secret).update(id + ":" + code).digest("hex");
}
async function issueCode(id: string, origin: string) {
  const now = new Date();
  const code = String(randomInt(0, 1000000)).padStart(6, "0");
  const digest = otpDigest(id, code);
  await Account.updateOne({ _id: id, "application.sendWindow": { $lte: new Date(Date.now() - 3600000) } },
    { $set: { "application.sendCount": 0, "application.sendWindow": now } });
  const user = await Account.findOneAndUpdate({ _id: id, "application.status": "approved",
    $and: [ { $or: [{ "application.resendAfter": { $exists: false } }, { "application.resendAfter": { $lte: now } }] },
      { $or: [{ "application.sendCount": { $lt: 5 } }, { "application.sendCount": { $exists: false } }] } ] },
    { $set: { "application.otpDigest": digest, "application.otpExpires": new Date(Date.now() + 600000),
      "application.otpAttempts": 0, "application.resendAfter": new Date(Date.now() + 60000),
      "application.delivery": "sending" }, $inc: { "application.sendCount": 1 } });
  if (!user) return "limited";
  try {
    await sendVerification(user.email, code, origin);
    await Account.updateOne({ _id: id, "application.otpDigest": digest }, { $set: { "application.delivery": "sent" } });
    return "sent";
  } catch {
    await Account.updateOne({ _id: id, "application.otpDigest": digest }, {
      $set: { "application.delivery": "failed" }, $unset: { "application.otpDigest": 1 } });
    return "failed";
  }
}
export function mentorRoutes(app: express.Express, deps: {
  origin: string; derive: (password: string, salt: string) => Promise<Buffer>;
  admin: express.RequestHandler;
}) {
  app.post("/api/auth/mentor/apply", express.json({ limit: "7mb" }), async (req, res) => {
    const b = req.body ?? {};
    const fields = ["firstName", "lastName", "professionalTitle", "organization", "qualifications", "biography", "portfolio"];
    const limits = [60, 60, 120, 160, 2000, 4000, 500];
    const email = emailOf(b.email);
    if (Object.keys(b).some(k => ![...fields, "email", "password", "confirmPassword", "experience", "expertise", "terms", "cv"].includes(k)) ||
      fields.some((f, i) => typeof b[f] !== "string" || !b[f].trim() || b[f].length > limits[i]) ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
      typeof b.password !== "string" || b.password.length < 12 || b.password.length > 256 || b.password !== b.confirmPassword ||
      b.terms !== true || !Number.isInteger(b.experience) || b.experience < 0 || b.experience > 80 ||
      !Array.isArray(b.expertise) || b.expertise.length < 1 || b.expertise.length > 20 ||
      b.expertise.some((v: unknown) => typeof v !== "string" || !v.trim() || v.length > 80)) {
      fail(res, 400, "Check all application fields, password confirmation and terms acceptance."); return;
    }
    try { if (!["https:", "http:"].includes(new URL(b.portfolio).protocol)) throw new Error(); }
    catch { fail(res, 400, "Enter a valid professional URL."); return; }
    if (typeof b.cv !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(b.cv)) { fail(res, 400, "Upload a PDF CV."); return; }
    const cv = Buffer.from(b.cv, "base64");
    if (cv.length > 5 * 1024 * 1024) { fail(res, 413, "CV must be 5 MB or smaller."); return; }
    try {
      if (!cv.subarray(0, 8).toString().startsWith("%PDF-") || !cv.subarray(-1024).toString().includes("%%EOF")) throw new Error();
      const pdf = await PDFDocument.load(cv, { throwOnInvalidObject: true });
      if (pdf.isEncrypted || pdf.getPageCount() < 1 || pdf.getPageCount() > 100) throw new Error();
    } catch { fail(res, 400, "CV must be a readable, unencrypted PDF of 1–100 pages."); return; }
    const salt = randomBytes(16).toString("hex");
    const key = await deps.derive(b.password, salt);
    await Account.create({ email, fullName: b.firstName.trim() + " " + b.lastName.trim(),
      hash: salt + ":" + key.toString("hex"), role: "mentor",
      application: { ...Object.fromEntries(fields.map(f => [f, b[f].trim()])),
        experience: b.experience, expertise: b.expertise.map((v: string) => v.trim()), cv,
        termsAcceptedAt: new Date(), status: "pending" } });
    res.status(201).json({ status: "pending" });
  });
  app.post("/api/auth/mentor/verify", async (req, res) => {
    const email = emailOf(req.body?.email), code = req.body?.code;
    if (typeof code !== "string" || !/^\d{6}$/.test(code)) { fail(res, 400, "Enter the six-digit code."); return; }
    const user = await Account.findOneAndUpdate({ email, role: "mentor", "application.status": "approved",
      "application.otpExpires": { $gt: new Date() }, "application.otpAttempts": { $lt: 5 },
      "application.delivery": "sent" }, { $inc: { "application.otpAttempts": 1 } }).select("+application.otpDigest");
    if (!user || user.application?.otpDigest !== otpDigest(user.id, code)) {
      fail(res, 400, "Code is invalid, expired or exhausted. Request another code if needed."); return;
    }
    const result = await Account.updateOne({ _id: user._id, "application.status": "approved",
      "application.otpDigest": user.application.otpDigest, "application.otpExpires": { $gt: new Date() } },
      { $set: { "application.status": "active", "application.verifiedAt": new Date() },
        $unset: { "application.otpDigest": 1, "application.otpExpires": 1 } });
    if (!result.modifiedCount) { fail(res, 400, "Code has already been used or replaced."); return; }
    res.json({ status: "active" });
  });
  app.post("/api/auth/mentor/resend", async (req, res) => {
    const user = await Account.findOne({ email: emailOf(req.body?.email), "application.status": "approved" });
    if (user) { try { await issueCode(user.id, deps.origin); } catch { /* generic response prevents account enumeration */ } }
    res.status(202).json({ message: "If your application is approved and eligible, a code will arrive shortly. Wait at least 60 seconds; at most five emails per hour." });
  });
  app.use("/api/auth/admin", deps.admin);
  app.get("/api/auth/admin/mentors", async (req, res) => {
    const status = typeof req.query.status === "string" ? req.query.status : "";
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 120) : "";
    if (status && !statuses.includes(status)) { res.sendStatus(400); return; }
    const filter: Record<string, unknown> = { role: "mentor" };
    if (status) filter["application.status"] = status;
    if (search) {
      const regex = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.$or = [{ email: { $regex: regex, $options: "i" } }, { fullName: { $regex: regex, $options: "i" } }];
    }
    const page = Math.max(0, Math.min(100000, Number(req.query.page) || 0));
    const users = await Account.find(filter).sort({ "application.submittedAt": -1, _id: -1 }).skip(Math.floor(page) * 25).limit(25);
    res.json({ applications: users, total: await Account.countDocuments(filter) });
  });
  app.param("id", (_req, res, next, id) => { if (!mongoose.isValidObjectId(id)) res.sendStatus(404); else next(); });
  app.get("/api/auth/admin/mentors/:id/cv", async (req, res) => {
    const user = await Account.findOne({ _id: req.params.id, role: "mentor" }).select("+application.cv");
    if (!user?.application?.cv) { res.sendStatus(404); return; }
    res.set({ "Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="mentor-cv.pdf"',
      "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox" }).send(user.application.cv);
  });
  app.post("/api/auth/admin/mentors/:id/decision", async (req, res) => {
    const { decision, reason } = req.body ?? {};
    if (!["approved", "rejected"].includes(decision) || (decision === "rejected" &&
      (typeof reason !== "string" || !reason.trim() || reason.length > 2000))) { res.sendStatus(400); return; }
    // Validate mail configuration before changing approval state.
    if (decision === "approved") { try { otpDigest(String(req.params.id), "000000"); } catch { fail(res, 503, "Verification service is not configured."); return; } }
    const user = await Account.findOneAndUpdate({ _id: req.params.id, role: "mentor", "application.status": "pending" },
      { $set: { "application.status": decision, "application.reviewer": res.locals.adminId,
        "application.reviewedAt": new Date(), "application.sendWindow": new Date(),
        ...(decision === "rejected" ? { "application.rejectionReason": reason.trim() } : {}) } });
    if (!user) { fail(res, 409, "Application has already been reviewed or does not exist."); return; }
    const delivery = decision === "approved" ? await issueCode(user.id, deps.origin) : undefined;
    res.json({ status: decision, delivery });
  });
  app.post("/api/auth/admin/mentors/:id/resend", async (req, res) => {
    try {
      const delivery = await issueCode(String(req.params.id), deps.origin);
      res.status(delivery === "limited" ? 429 : delivery === "failed" ? 503 : 200).json({ delivery });
    } catch { fail(res, 503, "Verification service is not configured."); }
  });
}
