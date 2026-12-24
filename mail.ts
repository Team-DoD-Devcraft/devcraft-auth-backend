import nodemailer from "nodemailer";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { randomUUID } from "node:crypto";

export async function sendVerification(email: string, code: string, origin: string) {
  const url = new URL("/mentor/verify", origin).href;
  const htmlUrl = url.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  const senderEmail = process.env.MAIL_FROM_EMAIL?.trim();
  const from = senderEmail
    ? { name: process.env.MAIL_FROM_NAME?.trim() || "DevCraft", address: senderEmail }
    : process.env.MAIL_FROM?.trim();
  const message = {
    from: from || "DevCraft <no-reply@devcraft.test>",
    to: { address: email, name: "" },
    subject: "Verify your DevCraft mentor email",
    text: [
      "Your DevCraft mentor application has been approved.",
      "To activate your account, open the verification page and enter your email address.",
      url,
      "",
      "Verification code: " + code,
      "This single-use code expires in 10 minutes. Keep it private.",
      "",
      "If you did not apply to become a DevCraft mentor, you can ignore this email.",
    ].join("\n"),
    html: `<!doctype html>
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
