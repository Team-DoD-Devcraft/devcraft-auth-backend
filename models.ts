import mongoose from "mongoose";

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
export const Account = mongoose.model("Account", new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  fullName: { type: String, required: true }, contactNumber: { type: String, maxlength: 32 },
  hash: { type: String, required: true, select: false },
  role: { type: String, enum: ["student", "mentor", "admin"], default: "student" },
  application,
}));
export function canLogin(user: { role?: string | null; application?: { status?: string | null } | null }) {
  return user.role !== "mentor" || user.application?.status === "active";
}
