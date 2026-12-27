import dotenv from "dotenv";
import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import mongoose from "mongoose";
import { authDatabaseName } from "./auth-database.js";
import { sendMentorInvitation } from "./mail.js";
import { Account, AuthAuditLog, MentorApplication, MentorInvitation } from "./models.js";

export interface LegacyMentorMigrationSummary {
  dryRun: boolean;
  scanned: number;
  created: number;
  skipped: number;
  ambiguousCount: number;
  invitationsCreated: number;
  invitationsSent: number;
  invitationsFailed: number;
  statusBreakdown: {
    pending: number;
    approved: number;
    rejected: number;
  };
}

export async function migrateLegacyMentorApplications(
  options: { apply?: boolean; origin?: string } = {},
): Promise<LegacyMentorMigrationSummary> {
  const apply = options.apply === true;
  const origin = options.origin ?? process.env.FRONTEND_ORIGIN ?? "http://localhost:5173";
  const legacyAccounts = await Account.find({
    "application.status": { $exists: true },
  })
    .select("+application.cv")
    .lean();

  let created = 0;
  let skipped = 0;
  let ambiguousCount = 0;
  let invitationsCreated = 0;
  let invitationsSent = 0;
  let invitationsFailed = 0;
  const statusBreakdown = { pending: 0, approved: 0, rejected: 0 };

  for (const acc of legacyAccounts) {
    const app = acc.application;
    if (!app || !app.status) {
      ambiguousCount += 1;
      continue;
    }

    const migratedApplication = await MentorApplication.findOne({ legacyAccountId: acc._id });
    if (migratedApplication) {
      if (apply && migratedApplication.status === "approved") {
        const activeInvitation = await MentorInvitation.findOne({
          applicationId: migratedApplication._id,
          status: { $in: ["pending_delivery", "sent", "delivery_failed"] },
        });
        if (!activeInvitation) {
          const rawToken = randomBytes(32).toString("hex");
          const now = new Date();
          const invitation = await MentorInvitation.create({
            applicationId: migratedApplication._id,
            applicationRef: migratedApplication.applicationRef,
            emailNormalized: migratedApplication.emailNormalized,
            tokenHash: createHash("sha256").update(rawToken).digest("hex"),
            status: "pending_delivery",
            expiresAt: new Date(now.getTime() + 72 * 3600_000),
            deliveryAttempts: 1,
            createdBy: acc._id,
          });
          invitationsCreated += 1;
          await AuthAuditLog.create({
            action: "mentor_invitation_created",
            actor: acc._id,
            target: invitation._id,
            targetType: "mentor_invitation",
            outcome: "success",
            metadata: { applicationRef: migratedApplication.applicationRef, source: "legacy-migration" },
          });
          try {
            await sendMentorInvitation(migratedApplication.emailNormalized, rawToken, origin, 72);
            await MentorInvitation.updateOne({ _id: invitation._id }, { $set: { status: "sent", sentAt: new Date() } });
            invitationsSent += 1;
          } catch (err) {
            const safeError = err instanceof Error ? err.message.slice(0, 280) : "Email delivery failed.";
            await MentorInvitation.updateOne({ _id: invitation._id }, { $set: { status: "delivery_failed", lastDeliveryError: safeError } });
            invitationsFailed += 1;
          }
        }
      }
      skipped += 1;
      continue;
    }

    let targetStatus: "pending" | "approved" | "rejected";
    if (app.status === "pending") {
      targetStatus = "pending";
      statusBreakdown.pending += 1;
    } else if (app.status === "approved" || app.status === "active") {
      targetStatus = "approved";
      statusBreakdown.approved += 1;
    } else if (app.status === "rejected") {
      targetStatus = "rejected";
      statusBreakdown.rejected += 1;
    } else {
      ambiguousCount += 1;
      continue;
    }

    if (apply) {
      const cvBuf = app.cv
        ? Buffer.from(app.cv as unknown as Uint8Array)
        : Buffer.alloc(0);
      const cvSha256 = cvBuf.length
        ? createHash("sha256").update(cvBuf).digest("hex")
        : "legacy-missing-cv";
      const firstName = (app.firstName || acc.fullName?.split(/\s+/)[0] || "Legacy").slice(0, 60);
      const lastName = (app.lastName || acc.fullName?.split(/\s+/).slice(1).join(" ") || "Mentor").slice(0, 60);

      const migratedApplication = await MentorApplication.create({
        applicationRef: `MNT-LEG-${randomBytes(3).toString("hex").toUpperCase()}`,
        firstName,
        lastName,
        applicantName: acc.fullName || `${firstName} ${lastName}`,
        emailNormalized: acc.email.trim().toLowerCase(),
        contactNumber: acc.contactNumber || "0000000",
        professionalTitle: app.professionalTitle || "Mentor",
        organization: app.organization ?? "",
        qualifications: app.qualifications ?? "",
        experience: typeof app.experience === "number" ? app.experience : 0,
        expertise: Array.isArray(app.expertise) && app.expertise.length ? app.expertise : ["General"],
        biography: app.biography ?? "",
        portfolioLinks: app.portfolio ? [app.portfolio] : [],
        cvStorageKey: "legacy-embedded-cv",
        cvFileName: "legacy-mentor-cv.pdf",
        cvMimeType: "application/pdf",
        cvSize: Math.max(1, cvBuf.length),
        cvSha256,
        termsAcceptedAt: app.termsAcceptedAt ?? app.submittedAt ?? new Date(),
        privacyNoticeVersion: "legacy",
        status: targetStatus,
        submittedAt: app.submittedAt ?? new Date(),
        reviewedBy: app.reviewer ?? undefined,
        reviewedAt: app.reviewedAt ?? undefined,
        decisionAt: app.reviewedAt ?? app.verifiedAt ?? undefined,
        rejectionReason: app.rejectionReason ?? undefined,
        legacyAccountId: acc._id,
      });
      created += 1;

      if (targetStatus === "approved") {
        const rawToken = randomBytes(32).toString("hex");
        const now = new Date();
        const invitation = await MentorInvitation.create({
          applicationId: migratedApplication._id,
          applicationRef: migratedApplication.applicationRef,
          emailNormalized: migratedApplication.emailNormalized,
          tokenHash: createHash("sha256").update(rawToken).digest("hex"),
          status: "pending_delivery",
          expiresAt: new Date(now.getTime() + 72 * 3600_000),
          deliveryAttempts: 1,
          createdBy: acc._id,
        });
        invitationsCreated += 1;
        await AuthAuditLog.create({
          action: "mentor_invitation_created",
          actor: acc._id,
          target: invitation._id,
          targetType: "mentor_invitation",
          outcome: "success",
          metadata: { applicationRef: migratedApplication.applicationRef, source: "legacy-migration" },
        });
        try {
          await sendMentorInvitation(migratedApplication.emailNormalized, rawToken, origin, 72);
          await MentorInvitation.updateOne({ _id: invitation._id }, { $set: { status: "sent", sentAt: new Date() } });
          invitationsSent += 1;
        } catch (err) {
          const safeError = err instanceof Error ? err.message.slice(0, 280) : "Email delivery failed.";
          await MentorInvitation.updateOne({ _id: invitation._id }, { $set: { status: "delivery_failed", lastDeliveryError: safeError } });
          invitationsFailed += 1;
        }
      }
    }
  }

  return {
    dryRun: !apply,
    scanned: legacyAccounts.length,
    created,
    skipped,
    ambiguousCount,
    invitationsCreated,
    invitationsSent,
    invitationsFailed,
    statusBreakdown,
  };
}

const isCli =
  process.argv[1]?.endsWith("migrate-legacy-mentors.ts") ||
  process.argv[1]?.endsWith("migrate-legacy-mentors.js");

if (isCli) {
  const apply = process.argv.includes("--apply");
  const envArg = process.argv.find((a) => a.startsWith("--env-file="))?.slice("--env-file=".length);
  const envFile = envArg ?? (existsSync(".env.cloud-development.local") ? ".env.cloud-development.local" : ".env");
  const parsed = dotenv.config({ path: envFile, processEnv: {}, override: true, quiet: true });
  const uri = parsed.parsed?.MONGODB_URI?.trim();
  if (!uri) {
    throw new Error(`Missing MONGODB_URI in env file: ${envFile}`);
  }
  const dbName = authDatabaseName(uri, parsed.parsed?.NODE_ENV);
  mongoose.set("autoCreate", apply);
  mongoose.set("autoIndex", apply);
  await mongoose.connect(uri, {
    dbName,
    autoCreate: apply,
    autoIndex: apply,
    serverSelectionTimeoutMS: 10000,
  });
  try {
    const summary = await migrateLegacyMentorApplications({ apply });
    console.log(JSON.stringify({ database: dbName, ...summary }));
  } finally {
    await mongoose.disconnect();
  }
}
