import nodemailer from "nodemailer";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { randomUUID } from "node:crypto";

function escapeHtml(value: string) {
  return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

async function deliverMail(email: string, subject: string, text: string, html: string) {
  const senderEmail = process.env.MAIL_FROM_EMAIL?.trim();
  const from = senderEmail
    ? { name: process.env.MAIL_FROM_NAME?.trim() || "DevCraft", address: senderEmail }
    : process.env.MAIL_FROM?.trim();
  const message = {
    from: from || "DevCraft <no-reply@devcraft.test>",
    to: { address: email, name: "" },
    subject,
    text,
    html,
  };
  if (process.env.MAIL_TRANSPORT === "file" && process.env.NODE_ENV !== "production") {
    if (!process.env.DEV_MAIL_DIR) throw new Error("DEV_MAIL_DIR required");
    const dir = resolve(process.env.DEV_MAIL_DIR);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const result = await nodemailer.createTransport({ streamTransport: true, buffer: true }).sendMail(message);
    await writeFile(resolve(dir, randomUUID() + ".eml"), result.message, { mode: 0o600 });
    return;
  }
  const host = process.env.SMTP_HOST?.trim();
  const port = Number(process.env.SMTP_PORT || 587);
  const user = process.env.SMTP_USER?.trim();
  const pass = process.env.SMTP_PASSWORD;
  const localSmtp = process.env.NODE_ENV === "local-smtp";
  if (process.env.MAIL_TRANSPORT !== "smtp" || !host || !from ||
      !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("SMTP transport is not configured");
  }
  if ((localSmtp || host.toLowerCase() === "smtp.gmail.com" || user || pass) && (!user || !pass)) {
    throw new Error("SMTP credentials are required");
  }
  if (localSmtp && email.toLowerCase() !== process.env.SMTP_TEST_RECIPIENT?.trim().toLowerCase()) {
    throw new Error("Recipient is not confirmed for local SMTP");
  }
  const secure = port === 465;
  const transport = nodemailer.createTransport({
    host, port, secure, requireTLS: !secure,
    auth: user && pass ? { user, pass } : undefined,
    logger: false, debug: false, transactionLog: false,
    connectionTimeout: 10000, socketTimeout: 15000,
  });
  await transport.sendMail(message);
}

export async function sendVerification(email: string, code: string, origin: string) {
  const url = new URL("/mentor/verify", origin).href;
  const htmlUrl = escapeHtml(url);
  await deliverMail(
    email,
    "Verify your DevCraft mentor email",
    [
      "Your DevCraft mentor application has been approved.",
      "To activate your account, open the verification page and enter your email address.",
      url,
      "",
      "Verification code: " + code,
      "This single-use code expires in 10 minutes. Keep it private.",
      "",
      "If you did not apply to become a DevCraft mentor, you can ignore this email.",
    ].join("\n"),
    `<!doctype html>
<html lang="en">
<body style="margin:0;padding:24px 12px;background:#f2f4fa;color:#172033;font-family:Arial,sans-serif">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
        style="max-width:560px;background:#ffffff;border:1px solid #dce1ee;border-radius:12px">
        <tr><td style="padding:28px;line-height:1.5">
          <p style="margin:0 0 16px;color:#4630bd;font-size:18px;font-weight:bold">DevCraft</p>
          <h1 style="margin:0 0 12px;font-size:25px;line-height:1.25">Your mentor application has been approved</h1>
          <p>To activate your account, open the verification page and enter your email address and the code below.</p>
          <p style="margin:20px 0">
            <a href="${htmlUrl}" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#4630bd;color:#ffffff;font-weight:bold;text-decoration:none">Verify your email</a>
          </p>
          <p style="margin:0;padding:16px;background:#f2f4fa;border-radius:6px;text-align:center">
            Verification code<br>
            <strong style="font-family:monospace;font-size:28px;letter-spacing:5px">${code}</strong>
          </p>
          <p>This single-use code expires in <strong>10 minutes</strong>. Keep it private.</p>
          <p style="margin:20px 0 0;padding-top:16px;border-top:1px solid #dce1ee;color:#46516a;font-size:14px">
            If you did not apply to become a DevCraft mentor, you can ignore this email.
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`,
  );
}

export async function sendStudentVerification(email: string, code: string, origin: string) {
  const url = new URL("/verify-email", origin);
  url.searchParams.set("email", email);
  const htmlUrl = escapeHtml(url.href);
  const safeCode = escapeHtml(code);
  await deliverMail(
    email,
    "Verify your DevCraft Student account",
    [
      "Hello,",
      "",
      "Welcome to DevCraft. To activate your Student account, open the verification page and enter the six-digit verification code below.",
      "Entering the verification code is required to complete verification.",
      "",
      "Verification page: " + url.href,
      "Verification code: " + code,
      "This single-use code expires in 10 minutes. Keep it private.",
      "",
      "If you did not create a DevCraft account, you can safely ignore this email.",
      "",
      "DevCraft Team",
    ].join("\n"),
    `<!doctype html>
<html lang="en">
<body style="margin:0;padding:24px 12px;background:#f2f4fa;color:#172033;font-family:Arial,sans-serif">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
        style="max-width:560px;background:#ffffff;border:1px solid #dce1ee;border-radius:12px">
        <tr><td style="padding:28px;line-height:1.5">
          <p style="margin:0 0 16px;color:#4630bd;font-size:18px;font-weight:bold">DevCraft</p>
          <h1 style="margin:0 0 12px;font-size:25px;line-height:1.25">Verify your email address</h1>
          <p>Hello,</p>
          <p>Welcome to DevCraft. To activate your Student account, open the verification page and enter the six-digit verification code below. Entering the code is required to complete verification.</p>
          <p style="margin:20px 0">
            <a href="${htmlUrl}" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#4630bd;color:#ffffff;font-weight:bold;text-decoration:none">Verify email address</a>
          </p>
          <p style="margin:0;padding:16px;background:#f2f4fa;border-radius:6px;text-align:center">
            Verification code<br>
            <strong style="font-family:monospace;font-size:28px;letter-spacing:5px">${safeCode}</strong>
          </p>
          <p>This single-use code expires in <strong>10 minutes</strong>. Keep it private.</p>
          <p style="margin:20px 0 0;padding-top:16px;border-top:1px solid #dce1ee;color:#46516a;font-size:14px">
            If you did not create a DevCraft account, you can safely ignore this email.<br>
            DevCraft Team
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`,
  );
}

export async function sendPasswordReset(email: string, token: string, origin: string) {
  const url = new URL("/reset-password", origin);
  url.hash = "token=" + encodeURIComponent(token);
  const htmlUrl = escapeHtml(url.href);
  await deliverMail(
    email,
    "Reset your DevCraft password",
    [
      "A password reset was requested for your DevCraft account.",
      "Open the link below within 15 minutes to set a new password:",
      url.href,
      "",
      "Reset token: " + token,
      "If you did not request a password reset, you can ignore this email.",
    ].join("\n"),
    `<!doctype html>
<html lang="en">
<body style="margin:0;padding:24px 12px;background:#f2f4fa;color:#172033;font-family:Arial,sans-serif">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
        style="max-width:560px;background:#ffffff;border:1px solid #dce1ee;border-radius:12px">
        <tr><td style="padding:28px;line-height:1.5">
          <p style="margin:0 0 16px;color:#4630bd;font-size:18px;font-weight:bold">DevCraft</p>
          <h1 style="margin:0 0 12px;font-size:25px;line-height:1.25">Reset your password</h1>
          <p>Click the button below within <strong>15 minutes</strong> to choose a new password.</p>
          <p style="margin:20px 0">
            <a href="${htmlUrl}" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#4630bd;color:#ffffff;font-weight:bold;text-decoration:none">Reset password</a>
          </p>
          <p style="color:#46516a;font-size:14px">If you did not request a password reset, you can ignore this email.</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`,
  );
}

export async function sendMentorInvitation(
  email: string,
  token: string,
  origin: string,
  ttlHours = 72,
) {
  const url = new URL("/mentor/register", origin);
  url.hash = "token=" + encodeURIComponent(token);
  const htmlUrl = escapeHtml(url.href);
  await deliverMail(
    email,
    "Complete your DevCraft mentor registration",
    [
      "Your DevCraft mentor application has been approved.",
      `Open the link below within ${ttlHours} hours to complete your mentor registration:`,
      url.href,
      "",
      "This invitation is single-use and bound to your approved email address. Keep this link private.",
      "",
      "If you did not apply to become a DevCraft mentor, you can ignore this email.",
    ].join("\n"),
    `<!doctype html>
<html lang="en">
<body style="margin:0;padding:24px 12px;background:#f2f4fa;color:#172033;font-family:Arial,sans-serif">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
        style="max-width:560px;background:#ffffff;border:1px solid #dce1ee;border-radius:12px">
        <tr><td style="padding:28px;line-height:1.5">
          <p style="margin:0 0 16px;color:#4630bd;font-size:18px;font-weight:bold">DevCraft</p>
          <h1 style="margin:0 0 12px;font-size:25px;line-height:1.25">Your mentor application has been approved</h1>
          <p>Click the button below within <strong>${ttlHours} hours</strong> to complete your mentor registration (or link your existing DevCraft Student account).</p>
          <p style="margin:20px 0">
            <a href="${htmlUrl}" style="display:inline-block;padding:12px 20px;border-radius:6px;background:#4630bd;color:#ffffff;font-weight:bold;text-decoration:none">Complete mentor registration</a>
          </p>
          <p style="color:#46516a;font-size:14px">
            This invitation is single-use and bound to your approved email address. Keep it private.
          </p>
          <p style="margin:20px 0 0;padding-top:16px;border-top:1px solid #dce1ee;color:#46516a;font-size:14px">
            If you did not apply to become a DevCraft mentor, you can ignore this email.
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>`,
  );
}
