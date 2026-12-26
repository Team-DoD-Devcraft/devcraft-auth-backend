import { createHmac, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import mongoose from "mongoose";
import { Account, AuthAuditLog, canLogin } from "./models.js";
import { hasRole, primaryRole, resolveAccountRoles, validateRolesArray } from "./roles.js";

export function purposeScopedDigest(purpose: "student-verify" | "password-reset", id: string, secretValue: string) {
  const secret = process.env.OTP_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error("OTP_SECRET must contain at least 32 characters");
  }
  return createHmac("sha256", secret).update(`${purpose}:${id}:${secretValue}`).digest("hex");
}

export function safeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0 || a.length % 2 !== 0) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

export async function issueStudentVerificationCode(
  id: string,
  origin: string,
  sendMail: (email: string, code: string, origin: string) => Promise<void>,
): Promise<"sent" | "failed" | "limited"> {
  const now = new Date();
  const code = String(randomInt(0, 1000000)).padStart(6, "0");
  const digest = purposeScopedDigest("student-verify", id, code);
  await Account.updateOne(
    { _id: id, "studentVerification.sendWindow": { $lte: new Date(Date.now() - 3600000) } },
    { $set: { "studentVerification.sendCount": 0, "studentVerification.sendWindow": now } },
  );
  const user = await Account.findOneAndUpdate(
    {
      _id: id,
      emailVerified: false,
      suspended: { $ne: true },
      $or: [{ roles: "student" }, { role: "student" }],
      $and: [
        { $or: [{ "studentVerification.resendAfter": { $exists: false } }, { "studentVerification.resendAfter": { $lte: now } }] },
        { $or: [{ "studentVerification.sendCount": { $lt: 5 } }, { "studentVerification.sendCount": { $exists: false } }] },
      ],
    },
    {
      $set: {
        "studentVerification.otpDigest": digest,
        "studentVerification.otpExpires": new Date(Date.now() + 600000),
        "studentVerification.otpAttempts": 0,
        "studentVerification.resendAfter": new Date(Date.now() + 60000),
        "studentVerification.delivery": "sending",
      },
      $inc: { "studentVerification.sendCount": 1 },
    },
  );
  if (!user) return "limited";
  try {
    await sendMail(user.email, code, origin);
    await Account.updateOne(
      { _id: id, "studentVerification.otpDigest": digest },
      { $set: { "studentVerification.delivery": "sent" } },
    );
    return "sent";
  } catch {
    await Account.updateOne(
      { _id: id, "studentVerification.otpDigest": digest },
      { $set: { "studentVerification.delivery": "failed" }, $unset: { "studentVerification.otpDigest": 1 } },
    );
    return "failed";
  }
}

export async function issuePasswordResetToken(
  id: string,
  origin: string,
  sendMail: (email: string, token: string, origin: string) => Promise<void>,
): Promise<"sent" | "failed" | "limited"> {
  const now = new Date();
  const token = randomBytes(32).toString("hex");
  const digest = purposeScopedDigest("password-reset", id, token);
  await Account.updateOne(
    { _id: id, "passwordReset.sendWindow": { $lte: new Date(Date.now() - 3600000) } },
    { $set: { "passwordReset.sendCount": 0, "passwordReset.sendWindow": now } },
  );
  const user = await Account.findOneAndUpdate(
    {
      _id: id,
      suspended: { $ne: true },
      $and: [
        { $or: [{ "passwordReset.resendAfter": { $exists: false } }, { "passwordReset.resendAfter": { $lte: now } }] },
        { $or: [{ "passwordReset.sendCount": { $lt: 5 } }, { "passwordReset.sendCount": { $exists: false } }] },
      ],
    },
    {
      $set: {
        "passwordReset.tokenDigest": digest,
        "passwordReset.tokenExpires": new Date(Date.now() + 900000),
        "passwordReset.resendAfter": new Date(Date.now() + 60000),
        "passwordReset.delivery": "sending",
      },
      $inc: { "passwordReset.sendCount": 1 },
    },
  );
  if (!user) return "limited";
  try {
    await sendMail(user.email, token, origin);
    await Account.updateOne(
      { _id: id, "passwordReset.tokenDigest": digest },
      { $set: { "passwordReset.delivery": "sent" } },
    );
    return "sent";
  } catch {
    await Account.updateOne(
      { _id: id, "passwordReset.tokenDigest": digest },
      { $set: { "passwordReset.delivery": "failed" }, $unset: { "passwordReset.tokenDigest": 1 } },
    );
    return "failed";
  }
}

export const activeAdminFilter = {
  suspended: { $ne: true },
  $or: [
    { roles: "admin" as const },
    { roles: { $exists: false }, role: "admin" as const },
    { roles: null, role: "admin" as const },
  ],
};

let adminLifecycleQueue: Promise<unknown> = Promise.resolve();
function serializeAdminLifecycle<T>(work: () => Promise<T>): Promise<T> {
  const run = adminLifecycleQueue.then(work, work);
  adminLifecycleQueue = run.catch(() => undefined);
  return run;
}

// Internal lifecycle helpers preserved for Batch 1 role/suspension foundation;
// HTTP exposure remains deferred until the team approves the admin policy.
export function updateAccountRolesInternal(
  actorId: mongoose.Types.ObjectId,
  targetId: string,
  rawRoles: unknown,
  revokeSessions: (accountId: mongoose.Types.ObjectId) => Promise<void>,
) {
  return serializeAdminLifecycle(async () => {
    const nextRoles = validateRolesArray(rawRoles);
    const target = await Account.findById(targetId);
    if (!target) return { status: 404 as const };
    const prevRoles = (() => {
      try {
        return resolveAccountRoles(target);
      } catch {
        return [];
      }
    })();
    if (prevRoles.includes("admin") && !nextRoles.includes("admin")) {
      const activeAdmins = await Account.countDocuments(activeAdminFilter);
      if (activeAdmins <= 1) {
        return { status: 409 as const, error: "Cannot remove the last active administrator." };
      }
    }
    const updated = await Account.findOneAndUpdate(
      { _id: target._id, ...(prevRoles.includes("admin") && !nextRoles.includes("admin") ? activeAdminFilter : {}) },
      { $set: { roles: nextRoles }, $unset: { role: 1 } },
      { new: true },
    );
    if (!updated) {
      return { status: 409 as const, error: "Concurrent administrator role conflict." };
    }
    if (prevRoles.includes("admin") && !nextRoles.includes("admin")) {
      const remainingAdmins = await Account.countDocuments(activeAdminFilter);
      if (remainingAdmins < 1) {
        await Account.updateOne({ _id: target._id }, { $set: { roles: prevRoles } });
        return { status: 409 as const, error: "Cannot remove the last active administrator." };
      }
    }
    const removed = prevRoles.some((r) => !nextRoles.includes(r));
    if (removed || !nextRoles.length) {
      await revokeSessions(target._id);
    }
    await AuthAuditLog.create({
      action: "role_update",
      actor: actorId,
      target: target._id,
      previousRoles: prevRoles,
      newRoles: nextRoles,
    });
    return { status: 200 as const, subject: target.id, roles: nextRoles, role: primaryRole(nextRoles) };
  });
}

export function setAccountSuspensionInternal(
  actorId: mongoose.Types.ObjectId,
  targetId: string,
  suspended: boolean,
  reason: string | undefined,
  revokeSessions: (accountId: mongoose.Types.ObjectId) => Promise<void>,
) {
  return serializeAdminLifecycle(async () => {
    const target = await Account.findById(targetId);
    if (!target) return { status: 404 as const };
    if (suspended && String(target._id) === String(actorId)) {
      return { status: 409 as const, error: "Administrators cannot suspend their own account." };
    }
    if (suspended && hasRole(target, "admin") && !target.suspended) {
      const activeAdmins = await Account.countDocuments(activeAdminFilter);
      if (activeAdmins <= 1) {
        return { status: 409 as const, error: "Cannot suspend the last active administrator." };
      }
    }
    await Account.updateOne(
      { _id: target._id },
      suspended
        ? { $set: { suspended: true, suspendedAt: new Date(), suspendedBy: actorId, ...(reason ? { suspendedReason: reason } : {}) } }
        : { $set: { suspended: false }, $unset: { suspendedAt: 1, suspendedReason: 1, suspendedBy: 1 } },
    );
    if (suspended && hasRole(target, "admin")) {
      const remainingAdmins = await Account.countDocuments(activeAdminFilter);
      if (remainingAdmins < 1) {
        await Account.updateOne(
          { _id: target._id },
          { $set: { suspended: false }, $unset: { suspendedAt: 1, suspendedReason: 1, suspendedBy: 1 } },
        );
        return { status: 409 as const, error: "Cannot suspend the last active administrator." };
      }
    }
    if (suspended) {
      await revokeSessions(target._id);
    }
    await AuthAuditLog.create({
      action: suspended ? "suspend" : "unsuspend",
      actor: actorId,
      target: target._id,
      reason,
    });
    return { status: 200 as const, subject: target.id, suspended, canLoginAfter: canLogin({ ...target.toObject(), suspended }) };
  });
}
