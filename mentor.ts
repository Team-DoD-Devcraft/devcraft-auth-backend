import express from "express";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import mongoose from "mongoose";
import { rateLimit } from "express-rate-limit";
import { PDFDocument } from "pdf-lib";
import {
  Account,
  AuthAuditLog,
  MentorApplication,
  MentorInvitation,
} from "./models.js";
import { sendMentorInvitation } from "./mail.js";
import { resolveAccountRoles, type Role } from "./roles.js";
import { allocateUniqueUsername } from "./username.js";

const ACTIVE_INVITATION_STATUSES = ["pending_delivery", "sent", "delivery_failed"] as const;
const APPLICATION_STATUSES = ["pending", "under_review", "approved", "rejected"] as const;
const INVITATION_FILTER_STATUSES = [
  "not_created",
  "pending_delivery",
  "sent",
  "delivery_failed",
  "used",
  "expired",
  "revoked",
] as const;

const emailOf = (value: unknown) =>
  typeof value === "string" ? value.trim().toLowerCase() : "";

const fail = (res: express.Response, status: number, error: string, code?: string) => {
  res.status(status).json({ error, ...(code ? { code } : {}) });
};

function invitationTokenDigest(rawToken: string): string {
  return createHash("sha256").update(rawToken).digest("hex");
}

function invitationTtlHours(): number {
  const raw = Number(process.env.MENTOR_INVITATION_TTL_HOURS ?? "72");
  if (!Number.isFinite(raw) || raw < 1 || raw > 720) return 72;
  return Math.floor(raw);
}

function cvStorageDir(): string {
  const configured = process.env.CV_STORAGE_DIR?.trim();
  return configured ? resolve(configured) : resolve(process.cwd(), "uploads", "mentor-cvs");
}

function isSafeStorageKey(key: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.pdf$/i.test(key);
}

function maskEmail(email: string): string {
  const [local, domain] = email.split("@");
  if (!local || !domain) return "***";
  const visible = local.length <= 2 ? local[0] ?? "*" : local.slice(0, 2);
  return `${visible}***@${domain}`;
}

function effectiveInvitationStatus(
  inv: { status: string; expiresAt: Date } | null | undefined,
  now = new Date(),
): string {
  if (!inv) return "not_created";
  if (
    (inv.status === "sent" || inv.status === "pending_delivery" || inv.status === "delivery_failed") &&
    inv.expiresAt <= now
  ) {
    return "expired";
  }
  return inv.status;
}

async function createAndSendInvitation(params: {
  application: { _id: mongoose.Types.ObjectId; applicationRef: string; emailNormalized: string };
  adminId: mongoose.Types.ObjectId;
  origin: string;
  isResend?: boolean;
}): Promise<{
  invitationId: string;
  status: string;
  delivery: "sent" | "failed";
  expiresAt: Date;
}> {
  const now = new Date();
  const ttlHours = invitationTtlHours();
  const expiresAt = new Date(now.getTime() + ttlHours * 3600_000);
  const rawToken = randomBytes(32).toString("hex");
  const tokenHash = invitationTokenDigest(rawToken);

  if (params.isResend) {
    await MentorInvitation.updateMany(
      {
        applicationId: params.application._id,
        status: { $in: [...ACTIVE_INVITATION_STATUSES] },
      },
      {
        $set: {
          status: "revoked",
          revokedAt: now,
          revokedBy: params.adminId,
        },
      },
    );
  }

  const invitation = await MentorInvitation.create({
    applicationId: params.application._id,
    applicationRef: params.application.applicationRef,
    emailNormalized: params.application.emailNormalized,
    tokenHash,
    status: "pending_delivery",
    expiresAt,
    deliveryAttempts: 1,
    createdBy: params.adminId,
  });

  await AuthAuditLog.create({
    action: params.isResend ? "mentor_invitation_resent" : "mentor_invitation_created",
    actor: params.adminId,
    target: invitation._id,
    targetType: "mentor_invitation",
    outcome: "success",
    metadata: { applicationRef: params.application.applicationRef },
  });

  try {
    await sendMentorInvitation(params.application.emailNormalized, rawToken, params.origin, ttlHours);
    await MentorInvitation.updateOne(
      { _id: invitation._id, status: "pending_delivery" },
      { $set: { status: "sent", sentAt: new Date() }, $unset: { lastDeliveryError: 1 } },
    );
    await AuthAuditLog.create({
      action: "mentor_invitation_sent",
      actor: params.adminId,
      target: invitation._id,
      targetType: "mentor_invitation",
      outcome: "success",
      metadata: { applicationRef: params.application.applicationRef },
    });
    return {
      invitationId: String(invitation._id),
      status: "sent",
      delivery: "sent",
      expiresAt,
    };
  } catch (err) {
    const safeError = err instanceof Error ? err.message.slice(0, 280) : "Email delivery failed.";
    await MentorInvitation.updateOne(
      { _id: invitation._id, status: "pending_delivery" },
      { $set: { status: "delivery_failed", lastDeliveryError: safeError } },
    );
    await AuthAuditLog.create({
      action: "mentor_invitation_failed",
      actor: params.adminId,
      target: invitation._id,
      targetType: "mentor_invitation",
      outcome: "failure",
      metadata: { applicationRef: params.application.applicationRef },
    });
    return {
      invitationId: String(invitation._id),
      status: "delivery_failed",
      delivery: "failed",
      expiresAt,
    };
  }
}

export function mentorRoutes(
  app: express.Express,
  deps: {
    origin: string;
    derive: (password: string, salt: string) => Promise<Buffer>;
    admin: express.RequestHandler;
    resolveAuthenticatedAccount: (req: express.Request) => Promise<InstanceType<typeof Account> | null>;
    revokeSessions: (accountId: mongoose.Types.ObjectId) => Promise<void>;
  },
) {
  const publicApplyLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 20 });
  const invitationLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 40 });

  const handleMentorApply: express.RequestHandler = async (req, res) => {
    const b = req.body ?? {};
    const requiredText = [
      ["firstName", 60],
      ["lastName", 60],
      ["professionalTitle", 120],
    ] as const;
    const optionalText = [
      ["organization", 160],
      ["qualifications", 2000],
      ["biography", 4000],
      ["motivation", 2000],
      ["portfolio", 500],
      ["cvFileName", 180],
    ] as const;
    const allowedKeys = new Set([
      ...requiredText.map(([k]) => k),
      ...optionalText.map(([k]) => k),
      "contactNumber",
      "email",
      "experience",
      "expertise",
      "portfolioLinks",
      "terms",
      "cv",
    ]);

    const email = emailOf(b.email);
    const contactNumber = typeof b.contactNumber === "string" ? b.contactNumber.trim() : "";
    const validPhone =
      contactNumber.length >= 7 &&
      contactNumber.length <= 32 &&
      /^\+?[0-9\s()-]{7,32}$/.test(contactNumber) &&
      (contactNumber.match(/\d/g)?.length ?? 0) >= 7;

    if (
      Object.keys(b).some((k) => !allowedKeys.has(k)) ||
      requiredText.some(([f, max]) => typeof b[f] !== "string" || !b[f].trim() || b[f].length > max) ||
      optionalText.some(([f, max]) => b[f] !== undefined && (typeof b[f] !== "string" || b[f].length > max)) ||
      !validPhone ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      email.length > 254 ||
      b.terms !== true ||
      !Number.isInteger(b.experience) ||
      b.experience < 0 ||
      b.experience > 80 ||
      !Array.isArray(b.expertise) ||
      b.expertise.length < 1 ||
      b.expertise.length > 20 ||
      b.expertise.some((v: unknown) => typeof v !== "string" || !v.trim() || v.length > 80)
    ) {
      fail(res, 400, "Check all required application fields, contact number, and terms acceptance.");
      return;
    }

    const portfolioLinks: string[] = [];
    if (typeof b.portfolio === "string" && b.portfolio.trim()) {
      portfolioLinks.push(b.portfolio.trim());
    }
    if (b.portfolioLinks !== undefined) {
      if (!Array.isArray(b.portfolioLinks) || b.portfolioLinks.length > 5) {
        fail(res, 400, "Provide up to 5 professional links.");
        return;
      }
      for (const link of b.portfolioLinks) {
        if (typeof link !== "string" || link.length > 500) {
          fail(res, 400, "Enter valid professional URLs.");
          return;
        }
        if (link.trim()) portfolioLinks.push(link.trim());
      }
    }
    for (const urlText of portfolioLinks) {
      try {
        if (!["https:", "http:"].includes(new URL(urlText).protocol)) throw new Error();
      } catch {
        fail(res, 400, "Enter a valid professional URL.");
        return;
      }
    }

    if (typeof b.cv !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(b.cv)) {
      fail(res, 400, "Upload a PDF CV.");
      return;
    }
    const cv = Buffer.from(b.cv, "base64");
    if (cv.length < 1 || cv.length > 5 * 1024 * 1024) {
      fail(res, cv.length > 5 * 1024 * 1024 ? 413 : 400, "CV must be a PDF of 5 MB or smaller.");
      return;
    }
    try {
      if (!cv.subarray(0, 8).toString().startsWith("%PDF-") || !cv.subarray(-1024).toString().includes("%%EOF")) {
        throw new Error();
      }
      const pdf = await PDFDocument.load(cv, { throwOnInvalidObject: true });
      if (pdf.isEncrypted || pdf.getPageCount() < 1 || pdf.getPageCount() > 100) {
        throw new Error();
      }
    } catch {
      fail(res, 400, "CV must be a readable, unencrypted PDF of 1–100 pages.");
      return;
    }

    const existingActive = await MentorApplication.exists({
      emailNormalized: email,
      status: { $in: ["pending", "under_review"] },
    });
    if (existingActive) {
      fail(res, 409, "An active mentor application for this email is already pending review.");
      return;
    }

    const storageDir = cvStorageDir();
    const cvStorageKey = `${randomUUID()}.pdf`;
    const storagePath = join(storageDir, cvStorageKey);
    const cvSha256 = createHash("sha256").update(cv).digest("hex");
    const rawFileName = typeof b.cvFileName === "string" && b.cvFileName.trim() ? b.cvFileName.trim() : "mentor-cv.pdf";
    const safeFileName = rawFileName.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120) || "mentor-cv.pdf";

    await mkdir(storageDir, { recursive: true, mode: 0o700 });
    await writeFile(storagePath, cv, { mode: 0o600 });

    const applicationRef = `MNT-${randomBytes(4).toString("hex").toUpperCase()}`;
    const firstName = b.firstName.trim();
    const lastName = b.lastName.trim();
    const optionalValues = Object.fromEntries(
      (["organization", "qualifications", "biography", "motivation"] as const)
        .map((f) => [f, typeof b[f] === "string" ? b[f].trim() : ""])
        .filter(([, v]) => Boolean(v)),
    );

    try {
      const appDoc = await MentorApplication.create({
        applicationRef,
        firstName,
        lastName,
        applicantName: `${firstName} ${lastName}`,
        emailNormalized: email,
        contactNumber,
        professionalTitle: b.professionalTitle.trim(),
        ...optionalValues,
        experience: b.experience,
        expertise: b.expertise.map((v: string) => v.trim()),
        portfolioLinks,
        cvStorageKey,
        cvFileName: safeFileName.toLowerCase().endsWith(".pdf") ? safeFileName : `${safeFileName}.pdf`,
        cvMimeType: "application/pdf",
        cvSize: cv.length,
        cvSha256,
        termsAcceptedAt: new Date(),
        privacyNoticeVersion: "2026-12",
        status: "pending",
      });

      await AuthAuditLog.create({
        action: "mentor_application_submitted",
        target: appDoc._id,
        targetType: "mentor_application",
        outcome: "success",
        metadata: { applicationRef },
      });

      res.status(201).json({ status: "pending", applicationRef });
    } catch (err) {
      await unlink(storagePath).catch(() => {});
      throw err;
    }
  };

  app.post("/api/auth/mentor/apply", publicApplyLimiter, express.json({ limit: "7mb" }), handleMentorApply);
  app.post("/api/auth/mentor-applications", publicApplyLimiter, express.json({ limit: "7mb" }), handleMentorApply);

  // Obsolete OTP endpoints retired in favor of invitation-based registration.
  app.post("/api/auth/mentor/verify", (_req, res) => {
    fail(res, 410, "Mentor OTP verification has been retired. Use your mentor invitation link.");
  });
  app.post("/api/auth/mentor/resend", (_req, res) => {
    fail(res, 410, "Mentor OTP verification has been retired. Use your mentor invitation link.");
  });

  const handleValidateInvitation: express.RequestHandler = async (req, res) => {
    const rawToken =
      req.method === "POST"
        ? (req.body as { token?: unknown } | undefined)?.token
        : req.query.token;
    const token = typeof rawToken === "string" ? rawToken.trim() : "";
    if (!/^[0-9a-f]{64}$/i.test(token)) {
      fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
      return;
    }
    const tokenHash = invitationTokenDigest(token);
    const inv = await MentorInvitation.findOne({ tokenHash }).lean();
    if (
      !inv ||
      !ACTIVE_INVITATION_STATUSES.includes(inv.status as (typeof ACTIVE_INVITATION_STATUSES)[number]) ||
      inv.expiresAt <= new Date()
    ) {
      fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
      return;
    }
    const appDoc = await MentorApplication.findById(inv.applicationId).lean();
    if (!appDoc || appDoc.status !== "approved") {
      fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
      return;
    }
    res.json({
      valid: true,
      applicationRef: appDoc.applicationRef,
      applicantName: appDoc.applicantName,
      maskedEmail: maskEmail(inv.emailNormalized),
      expiresAt: inv.expiresAt.toISOString(),
    });
  };

  app.post("/api/auth/mentor/invitations/validate", invitationLimiter, handleValidateInvitation);
  app.post("/api/auth/mentor-invitations/validate", invitationLimiter, handleValidateInvitation);
  app.get("/api/auth/mentor/invitations/validate", invitationLimiter, handleValidateInvitation);
  app.get("/api/auth/mentor-invitations/validate", invitationLimiter, handleValidateInvitation);

  const handleCompleteInvitation: express.RequestHandler = async (req, res) => {
    const b = req.body ?? {};
    const token = typeof b.token === "string" ? b.token.trim() : "";
    const mode = b.mode === "link" ? "link" : b.mode === "register" ? "register" : "";
    if (!/^[0-9a-f]{64}$/i.test(token) || !mode) {
      fail(res, 400, "Provide a valid invitation token and completion mode.");
      return;
    }

    const tokenHash = invitationTokenDigest(token);
    const now = new Date();
    const inv = await MentorInvitation.findOne({ tokenHash }).lean();
    if (
      !inv ||
      !ACTIVE_INVITATION_STATUSES.includes(inv.status as (typeof ACTIVE_INVITATION_STATUSES)[number]) ||
      inv.expiresAt <= now
    ) {
      fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
      return;
    }

    const appDoc = await MentorApplication.findById(inv.applicationId).lean();
    if (!appDoc || appDoc.status !== "approved") {
      fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
      return;
    }

    if (mode === "link") {
      const account = await deps.resolveAuthenticatedAccount(req);
      if (!account) {
        fail(res, 401, "Sign in to your existing DevCraft Student account to link your Mentor role.");
        return;
      }
      if (account.suspended) {
        fail(res, 403, "Suspended accounts cannot link new roles.");
        return;
      }
      if (account.emailVerified === false) {
        fail(res, 403, "Verify your email address before linking your Mentor role.");
        return;
      }
      if (account.email.trim().toLowerCase() !== inv.emailNormalized) {
        fail(res, 403, "Signed-in account email does not match the approved mentor invitation.");
        return;
      }

      const consumed = await MentorInvitation.findOneAndUpdate(
        {
          _id: inv._id,
          status: { $in: [...ACTIVE_INVITATION_STATUSES] },
          expiresAt: { $gt: now },
        },
        { $set: { status: "used", usedAt: now, usedByAccountId: account._id } },
        { new: true },
      );
      if (!consumed) {
        fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
        return;
      }

      const currentRoles = resolveAccountRoles(account);
      const nextRoles: Role[] = currentRoles.includes("mentor") ? currentRoles : [...currentRoles, "mentor"];
      await Account.updateOne(
        { _id: account._id },
        {
          $set: { roles: nextRoles },
          $unset: { role: 1 },
          $inc: { roleVersion: 1 },
        },
      );

      await AuthAuditLog.create({
        action: "mentor_account_linked",
        actor: account._id,
        target: account._id,
        targetType: "account",
        outcome: "success",
        previousRoles: currentRoles,
        newRoles: nextRoles,
        metadata: { applicationRef: appDoc.applicationRef },
      });

      res.json({ status: "linked", roles: nextRoles });
      return;
    }

    // mode === "register" (New Mentor applicant without existing Account)
    const password = b.password;
    const confirmPassword = b.confirmPassword;
    if (
      typeof password !== "string" ||
      password.length < 12 ||
      password.length > 256 ||
      confirmPassword !== password ||
      b.terms !== true
    ) {
      fail(res, 400, "Provide a valid matching password (12–256 characters) and accept the terms.");
      return;
    }

    const existingAccount = await Account.exists({ email: inv.emailNormalized });
    if (existingAccount) {
      fail(
        res,
        409,
        "An account already exists for this email. Sign in with your existing account to link your Mentor role.",
        "ACCOUNT_EXISTS_LINK_REQUIRED",
      );
      return;
    }

    const consumed = await MentorInvitation.findOneAndUpdate(
      {
        _id: inv._id,
        status: { $in: [...ACTIVE_INVITATION_STATUSES] },
        expiresAt: { $gt: now },
      },
      { $set: { status: "used", usedAt: now } },
      { new: true },
    );
    if (!consumed) {
      fail(res, 400, "This mentor invitation link is invalid, expired, or has already been used.");
      return;
    }

    const salt = randomBytes(16).toString("hex");
    const key = await deps.derive(password, salt);
    const username = await allocateUniqueUsername(appDoc.applicantName, async (candidate) =>
      Boolean(await Account.exists({ username: candidate })),
    );

    try {
      const account = await Account.create({
        email: inv.emailNormalized,
        username,
        contactNumber: appDoc.contactNumber,
        fullName: appDoc.applicantName,
        hash: salt + ":" + key.toString("hex"),
        roles: ["mentor"],
        emailVerified: true,
        termsAcceptedAt: now,
        privacyNoticeVersion: "2026-12",
      });

      await MentorInvitation.updateOne({ _id: inv._id }, { $set: { usedByAccountId: account._id } });

      await AuthAuditLog.create({
        action: "mentor_registration_completed",
        actor: account._id,
        target: account._id,
        targetType: "account",
        outcome: "success",
        newRoles: ["mentor"],
        metadata: { applicationRef: appDoc.applicationRef },
      });

      res.status(201).json({ status: "active", roles: ["mentor"] });
    } catch (err) {
      // Restore invitation if account creation failed unexpectedly (e.g. concurrent account creation).
      await MentorInvitation.updateOne(
        { _id: inv._id, status: "used" },
        { $set: { status: inv.status }, $unset: { usedAt: 1 } },
      );
      const mongoErr = err as { code?: number };
      if (mongoErr?.code === 11000) {
        fail(
          res,
          409,
          "An account already exists for this email. Sign in with your existing account to link your Mentor role.",
          "ACCOUNT_EXISTS_LINK_REQUIRED",
        );
        return;
      }
      throw err;
    }
  };

  app.post("/api/auth/mentor/invitations/complete", invitationLimiter, handleCompleteInvitation);
  app.post("/api/auth/mentor-registration/complete", invitationLimiter, handleCompleteInvitation);

  // Admin Mentor Application Management
  app.use("/api/auth/admin", deps.admin);

  const handleListApplications: express.RequestHandler = async (req, res) => {
    const status = typeof req.query.status === "string" ? req.query.status : "";
    const invitationStatus = typeof req.query.invitationStatus === "string" ? req.query.invitationStatus : "";
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 120) : "";

    if (status && !APPLICATION_STATUSES.includes(status as (typeof APPLICATION_STATUSES)[number])) {
      res.sendStatus(400);
      return;
    }
    if (
      invitationStatus &&
      !INVITATION_FILTER_STATUSES.includes(invitationStatus as (typeof INVITATION_FILTER_STATUSES)[number])
    ) {
      res.sendStatus(400);
      return;
    }

    const filter: Record<string, unknown> = {};
    if (status) filter.status = status;
    if (search) {
      const regex = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.$or = [
        { emailNormalized: { $regex: regex, $options: "i" } },
        { applicantName: { $regex: regex, $options: "i" } },
        { professionalTitle: { $regex: regex, $options: "i" } },
        { applicationRef: { $regex: regex, $options: "i" } },
      ];
    }

    const page = Math.max(0, Math.min(100000, Math.floor(Number(req.query.page) || 0)));
    const allMatching = await MentorApplication.find(filter)
      .sort({ submittedAt: -1, _id: -1 })
      .lean();

    const appIds = allMatching.map((a) => a._id);
    const invitations = appIds.length
      ? await MentorInvitation.find({ applicationId: { $in: appIds } })
          .sort({ createdAt: -1 })
          .lean()
      : [];
    const latestInvByApp = new Map<string, (typeof invitations)[number]>();
    for (const inv of invitations) {
      const key = String(inv.applicationId);
      if (!latestInvByApp.has(key)) latestInvByApp.set(key, inv);
    }

    const now = new Date();
    const enriched = allMatching.map((a) => {
      const inv = latestInvByApp.get(String(a._id));
      const invStatus = effectiveInvitationStatus(inv, now);
      return {
        _id: String(a._id),
        applicationRef: a.applicationRef,
        fullName: a.applicantName,
        email: a.emailNormalized,
        contactNumber: a.contactNumber,
        status: a.status,
        submittedAt: a.submittedAt,
        reviewedAt: a.reviewedAt ?? null,
        decisionAt: a.decisionAt ?? null,
        rejectionReason: a.rejectionReason ?? null,
        reviewNotes: a.reviewNotes ?? "",
        application: {
          firstName: a.firstName,
          lastName: a.lastName,
          professionalTitle: a.professionalTitle,
          organization: a.organization ?? "",
          qualifications: a.qualifications ?? "",
          experience: a.experience,
          expertise: a.expertise,
          biography: a.biography ?? "",
          motivation: a.motivation ?? "",
          portfolioLinks: a.portfolioLinks ?? [],
          cvFileName: a.cvFileName,
          cvSize: a.cvSize,
          status: a.status,
          submittedAt: a.submittedAt,
          reviewedAt: a.reviewedAt ?? null,
          decisionAt: a.decisionAt ?? null,
          rejectionReason: a.rejectionReason ?? null,
          delivery: inv?.status === "sent" ? "sent" : inv?.status === "delivery_failed" ? "failed" : undefined,
        },
        invitation: inv
          ? {
              status: invStatus,
              expiresAt: inv.expiresAt,
              sentAt: inv.sentAt ?? null,
              usedAt: inv.usedAt ?? null,
              revokedAt: inv.revokedAt ?? null,
              deliveryAttempts: inv.deliveryAttempts ?? 0,
              lastDeliveryError: inv.lastDeliveryError ?? null,
            }
          : { status: "not_created" },
      };
    });

    const filtered = invitationStatus
      ? enriched.filter((item) => item.invitation.status === invitationStatus)
      : enriched;
    const total = filtered.length;
    const paged = filtered.slice(page * 25, page * 25 + 25);

    res.json({ applications: paged, total });
  };

  app.get("/api/auth/admin/mentors", handleListApplications);
  app.get("/api/auth/admin/mentor-applications", handleListApplications);

  app.param("id", (_req, res, next, id) => {
    if (!mongoose.isValidObjectId(id)) res.sendStatus(404);
    else next();
  });

  const handleGetDetail: express.RequestHandler = async (req, res) => {
    const appDoc = await MentorApplication.findById(req.params.id).lean();
    if (!appDoc) {
      res.sendStatus(404);
      return;
    }
    const inv = await MentorInvitation.findOne({ applicationId: appDoc._id }).sort({ createdAt: -1 }).lean();
    const now = new Date();
    res.json({
      _id: String(appDoc._id),
      applicationRef: appDoc.applicationRef,
      fullName: appDoc.applicantName,
      email: appDoc.emailNormalized,
      contactNumber: appDoc.contactNumber,
      status: appDoc.status,
      submittedAt: appDoc.submittedAt,
      reviewedBy: appDoc.reviewedBy ? String(appDoc.reviewedBy) : null,
      reviewedAt: appDoc.reviewedAt ?? null,
      reviewNotes: appDoc.reviewNotes ?? "",
      reviewHistory: appDoc.reviewHistory ?? [],
      decisionAt: appDoc.decisionAt ?? null,
      rejectionReason: appDoc.rejectionReason ?? null,
      application: {
        firstName: appDoc.firstName,
        lastName: appDoc.lastName,
        professionalTitle: appDoc.professionalTitle,
        organization: appDoc.organization ?? "",
        qualifications: appDoc.qualifications ?? "",
        experience: appDoc.experience,
        expertise: appDoc.expertise,
        biography: appDoc.biography ?? "",
        motivation: appDoc.motivation ?? "",
        portfolioLinks: appDoc.portfolioLinks ?? [],
        cvFileName: appDoc.cvFileName,
        cvSize: appDoc.cvSize,
        status: appDoc.status,
        submittedAt: appDoc.submittedAt,
      },
      invitation: inv
        ? {
            status: effectiveInvitationStatus(inv, now),
            expiresAt: inv.expiresAt,
            sentAt: inv.sentAt ?? null,
            usedAt: inv.usedAt ?? null,
            revokedAt: inv.revokedAt ?? null,
            deliveryAttempts: inv.deliveryAttempts ?? 0,
            lastDeliveryError: inv.lastDeliveryError ?? null,
          }
        : { status: "not_created" },
    });
  };

  app.get("/api/auth/admin/mentors/:id", handleGetDetail);
  app.get("/api/auth/admin/mentor-applications/:id", handleGetDetail);

  const handleGetCv: express.RequestHandler = async (req, res) => {
    const appDoc = await MentorApplication.findById(req.params.id).lean();
    if (!appDoc) {
      res.sendStatus(404);
      return;
    }

    let pdfBuffer: Buffer | null = null;
    if (appDoc.cvStorageKey && isSafeStorageKey(appDoc.cvStorageKey)) {
      try {
        pdfBuffer = await readFile(join(cvStorageDir(), appDoc.cvStorageKey));
      } catch {
        pdfBuffer = null;
      }
    }

    if (!pdfBuffer && appDoc.legacyAccountId) {
      const legacy = await Account.findById(appDoc.legacyAccountId).select("+application.cv");
      if (legacy?.application?.cv) {
        pdfBuffer = Buffer.from(legacy.application.cv);
      }
    }

    if (!pdfBuffer) {
      res.sendStatus(404);
      return;
    }

    await AuthAuditLog.create({
      action: "mentor_cv_viewed",
      actor: res.locals.adminId as mongoose.Types.ObjectId,
      target: appDoc._id,
      targetType: "mentor_application",
      outcome: "success",
      metadata: { applicationRef: appDoc.applicationRef },
    });

    res
      .set({
        "Content-Type": "application/pdf",
        "Content-Disposition": 'attachment; filename="mentor-cv.pdf"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox",
        "Cache-Control": "no-store",
      })
      .send(pdfBuffer);
  };

  app.get("/api/auth/admin/mentors/:id/cv", handleGetCv);
  app.get("/api/auth/admin/mentor-applications/:id/cv", handleGetCv);

  const handleStartReview: express.RequestHandler = async (req, res) => {
    const note = typeof req.body?.note === "string" ? req.body.note.trim().slice(0, 2000) : "";
    const adminId = res.locals.adminId as mongoose.Types.ObjectId;
    const now = new Date();
    const updated = await MentorApplication.findOneAndUpdate(
      { _id: req.params.id, status: { $in: ["pending", "under_review"] } },
      {
        $set: {
          status: "under_review",
          reviewedBy: adminId,
          reviewedAt: now,
          ...(note ? { reviewNotes: note } : {}),
        },
        $push: {
          reviewHistory: {
            actorSub: adminId,
            action: note ? "note_added" : "under_review",
            ...(note ? { note } : {}),
            toStatus: "under_review",
            createdAt: now,
          },
        },
      },
      { new: true },
    );

    if (!updated) {
      fail(res, 409, "Application is already decided or does not exist.");
      return;
    }

    await AuthAuditLog.create({
      action: "mentor_application_under_review",
      actor: adminId,
      target: updated._id,
      targetType: "mentor_application",
      outcome: "success",
      metadata: { applicationRef: updated.applicationRef },
    });

    res.json({
      status: updated.status,
      reviewNotes: updated.reviewNotes ?? "",
      reviewedAt: updated.reviewedAt,
    });
  };

  app.post("/api/auth/admin/mentors/:id/start-review", handleStartReview);
  app.post("/api/auth/admin/mentor-applications/:id/start-review", handleStartReview);

  const handleDecision = async (req: express.Request, res: express.Response, explicitDecision?: "approved" | "rejected") => {
    const decision = explicitDecision ?? req.body?.decision;
    const reason = req.body?.reason;
    const note = typeof req.body?.note === "string" ? req.body.note.trim().slice(0, 2000) : "";
    if (
      !["approved", "rejected"].includes(decision) ||
      (decision === "rejected" && (typeof reason !== "string" || !reason.trim() || reason.length > 2000))
    ) {
      res.sendStatus(400);
      return;
    }

    const adminId = res.locals.adminId as mongoose.Types.ObjectId;
    const now = new Date();
    const updated = await MentorApplication.findOneAndUpdate(
      { _id: req.params.id, status: { $in: ["pending", "under_review"] } },
      {
        $set: {
          status: decision,
          reviewedBy: adminId,
          reviewedAt: now,
          decisionAt: now,
          ...(note ? { reviewNotes: note } : {}),
          ...(decision === "rejected" ? { rejectionReason: reason.trim() } : {}),
        },
        $push: {
          reviewHistory: {
            actorSub: adminId,
            action: decision,
            ...(decision === "rejected" ? { note: reason.trim() } : note ? { note } : {}),
            toStatus: decision,
            createdAt: now,
          },
        },
      },
      { new: true },
    );

    if (!updated) {
      fail(res, 409, "Application has already been reviewed or does not exist.");
      return;
    }

    await AuthAuditLog.create({
      action: decision === "approved" ? "mentor_application_approved" : "mentor_application_rejected",
      actor: adminId,
      target: updated._id,
      targetType: "mentor_application",
      outcome: "success",
      ...(decision === "rejected" ? { reason: reason.trim() } : {}),
      metadata: { applicationRef: updated.applicationRef },
    });

    if (decision === "rejected") {
      res.json({ status: "rejected" });
      return;
    }

    const invResult = await createAndSendInvitation({
      application: updated,
      adminId,
      origin: deps.origin,
      isResend: false,
    });

    res.json({
      status: "approved",
      delivery: invResult.delivery,
      invitation: {
        status: invResult.status,
        expiresAt: invResult.expiresAt,
      },
    });
  };

  app.post("/api/auth/admin/mentors/:id/decision", (req, res) => void handleDecision(req, res));
  app.post("/api/auth/admin/mentor-applications/:id/approve", (req, res) => void handleDecision(req, res, "approved"));
  app.post("/api/auth/admin/mentor-applications/:id/reject", (req, res) => void handleDecision(req, res, "rejected"));

  const handleResendInvitation: express.RequestHandler = async (req, res) => {
    const appDoc = await MentorApplication.findById(req.params.id).lean();
    if (!appDoc || appDoc.status !== "approved") {
      fail(res, 409, "Only approved applications can resend an invitation.");
      return;
    }
    const latestInv = await MentorInvitation.findOne({ applicationId: appDoc._id }).sort({ createdAt: -1 }).lean();
    if (latestInv?.status === "used") {
      fail(res, 409, "This invitation has already been redeemed.");
      return;
    }
    if (latestInv?.createdAt && Date.now() - latestInv.createdAt.getTime() < 60_000) {
      fail(res, 429, "Wait at least 60 seconds before rotating/resending this invitation.");
      return;
    }

    const invResult = await createAndSendInvitation({
      application: appDoc,
      adminId: res.locals.adminId as mongoose.Types.ObjectId,
      origin: deps.origin,
      isResend: true,
    });

    res.status(invResult.delivery === "failed" ? 503 : 200).json({
      delivery: invResult.delivery,
      invitation: {
        status: invResult.status,
        expiresAt: invResult.expiresAt,
      },
    });
  };

  app.post("/api/auth/admin/mentors/:id/resend", handleResendInvitation);
  app.post("/api/auth/admin/mentor-applications/:id/resend-invitation", handleResendInvitation);

  const handleRevokeInvitation: express.RequestHandler = async (req, res) => {
    const appDoc = await MentorApplication.findById(req.params.id).lean();
    if (!appDoc || appDoc.status !== "approved") {
      fail(res, 409, "Only approved applications can revoke an invitation.");
      return;
    }
    const adminId = res.locals.adminId as mongoose.Types.ObjectId;
    const now = new Date();
    const revoked = await MentorInvitation.findOneAndUpdate(
      {
        applicationId: appDoc._id,
        status: { $in: [...ACTIVE_INVITATION_STATUSES] },
      },
      {
        $set: { status: "revoked", revokedAt: now, revokedBy: adminId },
      },
      { new: true },
    );
    if (!revoked) {
      fail(res, 409, "No active invitation exists to revoke.");
      return;
    }
    await MentorApplication.updateOne(
      { _id: appDoc._id },
      {
        $push: {
          reviewHistory: {
            actorSub: adminId,
            action: "invitation_revoked",
            createdAt: now,
          },
        },
      },
    );
    await AuthAuditLog.create({
      action: "mentor_invitation_revoked",
      actor: adminId,
      target: revoked._id,
      targetType: "mentor_invitation",
      outcome: "success",
      metadata: { applicationRef: appDoc.applicationRef },
    });
    res.json({ status: "revoked", revokedAt: now.toISOString() });
  };

  app.post("/api/auth/admin/mentors/:id/revoke-invitation", handleRevokeInvitation);
  app.post("/api/auth/admin/mentor-applications/:id/revoke-invitation", handleRevokeInvitation);
}
