import mongoose from "mongoose";
import { resolveAccountRoles, SUPPORTED_ROLES } from "./roles.js";

const application = new mongoose.Schema({
  firstName: String, lastName: String, professionalTitle: String, organization: String,
  qualifications: String, experience: Number, expertise: [String], biography: String, portfolio: String,
  termsAcceptedAt: Date,
  status: { type: String, enum: ["pending", "approved", "rejected", "active"], default: "pending" },
  submittedAt: { type: Date, default: Date.now }, reviewedAt: Date,
  reviewer: mongoose.Schema.Types.ObjectId, rejectionReason: String, verifiedAt: Date,
  cv: { type: Buffer, select: false },
  otpDigest: { type: String, select: false }, otpExpires: Date, otpAttempts: { type: Number, default: 0 },
  resendAfter: Date, sendWindow: Date, sendCount: { type: Number, default: 0 },
  delivery: { type: String, enum: ["sending", "sent", "failed"] },
}, { _id: false });
const verificationState = new mongoose.Schema({
  otpDigest: { type: String, select: false },
  otpExpires: Date,
  otpAttempts: { type: Number, default: 0 },
  resendAfter: Date,
  sendWindow: Date,
  sendCount: { type: Number, default: 0 },
  delivery: { type: String, enum: ["sending", "sent", "failed"] },
}, { _id: false });
const passwordResetState = new mongoose.Schema({
  tokenDigest: { type: String, select: false },
  tokenExpires: Date,
  resendAfter: Date,
  sendWindow: Date,
  sendCount: { type: Number, default: 0 },
  delivery: { type: String, enum: ["sending", "sent", "failed"] },
}, { _id: false });
export const Account = mongoose.model("Account", new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  username: { type: String, trim: true, unique: true, sparse: true },
  usernameNormalized: { type: String, trim: true, lowercase: true, unique: true, sparse: true },
  fullName: { type: String, required: true }, contactNumber: { type: String, maxlength: 32 },
  hash: { type: String, required: true, select: false },
  role: { type: String, enum: [...SUPPORTED_ROLES] },
  roles: { type: [{ type: String, enum: [...SUPPORTED_ROLES] }], default: undefined },
  roleVersion: { type: Number, default: 0 },
  tokenEpoch: { type: Number, default: 0 },
  emailVerified: { type: Boolean },
  termsAcceptedAt: Date,
  privacyNoticeVersion: { type: String, maxlength: 32 },
  studentVerification: verificationState,
  passwordReset: passwordResetState,
  suspended: { type: Boolean, default: false },
  suspendedAt: Date,
  suspendedReason: { type: String, maxlength: 500 },
  suspendedBy: mongoose.Schema.Types.ObjectId,
  application,
}));

const reviewHistoryEntrySchema = new mongoose.Schema({
  actorSub: { type: mongoose.Schema.Types.ObjectId, required: true },
  action: {
    type: String,
    enum: ["under_review", "note_added", "approved", "rejected", "invitation_resent", "invitation_revoked"],
    required: true,
  },
  note: { type: String, maxlength: 2000 },
  fromStatus: { type: String, maxlength: 32 },
  toStatus: { type: String, maxlength: 32 },
  createdAt: { type: Date, default: Date.now },
}, { _id: false });

export const MENTOR_APPLICATION_STATUSES = ["pending", "under_review", "approved", "rejected"] as const;
export type MentorApplicationStatus = (typeof MENTOR_APPLICATION_STATUSES)[number];

const mentorApplicationSchema = new mongoose.Schema({
  applicationRef: { type: String, required: true, unique: true },
  firstName: { type: String, required: true, maxlength: 60 },
  lastName: { type: String, required: true, maxlength: 60 },
  applicantName: { type: String, required: true, maxlength: 130 },
  emailNormalized: { type: String, required: true, lowercase: true, trim: true, index: true },
  contactNumber: { type: String, required: true, maxlength: 32 },
  professionalTitle: { type: String, required: true, maxlength: 120 },
  organization: { type: String, maxlength: 160 },
  qualifications: { type: String, maxlength: 2000 },
  experience: { type: Number, required: true, min: 0, max: 80 },
  expertise: { type: [String], required: true },
  biography: { type: String, maxlength: 4000 },
  motivation: { type: String, maxlength: 2000 },
  portfolioLinks: { type: [String], default: [] },
  cvStorageKey: { type: String, required: true },
  cvFileName: { type: String, required: true, maxlength: 180 },
  cvMimeType: { type: String, required: true, maxlength: 64 },
  cvSize: { type: Number, required: true, min: 1 },
  cvSha256: { type: String, required: true },
  termsAcceptedAt: { type: Date, required: true },
  privacyNoticeVersion: { type: String, required: true, default: "2026-12", maxlength: 32 },
  status: { type: String, enum: [...MENTOR_APPLICATION_STATUSES], default: "pending", index: true },
  submittedAt: { type: Date, default: Date.now },
  reviewedBy: mongoose.Schema.Types.ObjectId,
  reviewedAt: Date,
  reviewNotes: { type: String, maxlength: 4000 },
  reviewHistory: { type: [reviewHistoryEntrySchema], default: [] },
  decisionAt: Date,
  rejectionReason: { type: String, maxlength: 2000 },
  legacyAccountId: { type: mongoose.Schema.Types.ObjectId, index: true, sparse: true },
}, { timestamps: true });

export const MentorApplication = mongoose.model("MentorApplication", mentorApplicationSchema);

export const MENTOR_INVITATION_STATUSES = [
  "pending_delivery",
  "sent",
  "delivery_failed",
  "used",
  "expired",
  "revoked",
] as const;
export type MentorInvitationStatus = (typeof MENTOR_INVITATION_STATUSES)[number];

const mentorInvitationSchema = new mongoose.Schema({
  applicationId: { type: mongoose.Schema.Types.ObjectId, ref: "MentorApplication", required: true },
  applicationRef: { type: String, required: true },
  emailNormalized: { type: String, required: true, lowercase: true, trim: true, index: true },
  tokenHash: { type: String, required: true, unique: true, select: false },
  status: { type: String, enum: [...MENTOR_INVITATION_STATUSES], default: "pending_delivery", index: true },
  expiresAt: { type: Date, required: true },
  sentAt: Date,
  usedAt: Date,
  usedByAccountId: mongoose.Schema.Types.ObjectId,
  revokedAt: Date,
  revokedBy: mongoose.Schema.Types.ObjectId,
  deliveryAttempts: { type: Number, default: 0 },
  lastDeliveryError: { type: String, maxlength: 300 },
  createdBy: { type: mongoose.Schema.Types.ObjectId, required: true },
}, { timestamps: true });

mentorInvitationSchema.index(
  { applicationId: 1 },
  {
    unique: true,
    partialFilterExpression: {
      status: { $in: ["pending_delivery", "sent", "delivery_failed"] },
    },
  },
);

export const MentorInvitation = mongoose.model("MentorInvitation", mentorInvitationSchema);

export const AUDIT_ACTIONS = [
  "role_update",
  "suspend",
  "unsuspend",
  "mentor_application_submitted",
  "mentor_application_under_review",
  "mentor_application_approved",
  "mentor_application_rejected",
  "mentor_cv_viewed",
  "mentor_invitation_created",
  "mentor_invitation_sent",
  "mentor_invitation_failed",
  "mentor_invitation_resent",
  "mentor_invitation_revoked",
  "mentor_registration_completed",
  "mentor_account_linked",
] as const;

export const AuthAuditLog = mongoose.model("AuthAuditLog", new mongoose.Schema({
  action: { type: String, enum: [...AUDIT_ACTIONS], required: true },
  actor: { type: mongoose.Schema.Types.ObjectId },
  target: { type: mongoose.Schema.Types.ObjectId, required: true },
  targetType: { type: String, enum: ["account", "mentor_application", "mentor_invitation"], default: "account" },
  outcome: { type: String, enum: ["success", "failure"], default: "success" },
  previousRoles: [{ type: String, enum: [...SUPPORTED_ROLES] }],
  newRoles: [{ type: String, enum: [...SUPPORTED_ROLES] }],
  reason: { type: String, maxlength: 500 },
  metadata: { type: mongoose.Schema.Types.Mixed },
  createdAt: { type: Date, default: Date.now },
}));
export function canLogin(user: {
  role?: unknown;
  roles?: unknown;
  emailVerified?: boolean | null;
  suspended?: boolean | null;
  application?: { status?: string | null } | null;
}) {
  if (user.suspended) return false;
  let roles;
  try {
    roles = resolveAccountRoles(user);
  } catch {
    return false;
  }
  if (!roles.length) return false;
  if (roles.includes("student") && user.emailVerified === false) {
    return false;
  }
  const mentorOnly = roles.includes("mentor") && !roles.includes("student") && !roles.includes("admin");
  if (!mentorOnly) return true;
  if (user.application?.status) {
    return user.application.status === "active";
  }
  return user.emailVerified === true;
}
