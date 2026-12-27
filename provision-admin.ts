import "dotenv/config";
import mongoose from "mongoose";
import { authDatabaseName } from "./auth-database.js";
import { Account } from "./models.js";

// Operator-only: provision a new identity, never upgrade a student or mentor.
import { readFile } from "node:fs/promises";
import { randomBytes, scryptSync } from "node:crypto";
const [email, fullName, passwordFile] = process.argv.slice(2);
if (!email || !fullName || !passwordFile || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  throw new Error('Usage: npm run admin:create -- email "Full Name" /private/password-file');
}
const password = (await readFile(passwordFile, "utf8")).replace(/\r?\n$/, "");
if (password.length < 16 || password.length > 256) throw new Error("Use a password of 16–256 characters");
const uri = process.env.MONGODB_URI;
if (!uri) throw new Error("MONGODB_URI required");
await mongoose.connect(uri, { dbName: authDatabaseName(uri, process.env.NODE_ENV) });
try {
  await Account.init();
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64, { N: 131072, r: 8, p: 1, maxmem: 160 * 1024 * 1024 });
  await Account.create({ email: email.trim().toLowerCase(), fullName, hash: salt + ":" + hash.toString("hex"), role: "admin", roles: ["admin"] });
  console.log("Administrator identity created.");
} finally { await mongoose.disconnect(); }
