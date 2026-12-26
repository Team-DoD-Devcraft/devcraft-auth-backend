import dotenv from "dotenv";
import { existsSync } from "node:fs";
import mongoose from "mongoose";
import { Account } from "./models.js";
import { authDatabaseName } from "./auth-database.js";
import { allocateUniqueUsername } from "./username.js";

function setting(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

export interface BackfillResult {
  scanned: number;
  updated: number;
  skipped: number;
  dryRun: boolean;
  assignments: Array<{ userId: string; username: string }>;
}

export async function backfillMissingUsernames(options: { apply?: boolean } = {}): Promise<BackfillResult> {
  const apply = options.apply === true;
  const accounts = await Account.find({
    $or: [{ username: { $exists: false } }, { username: null }, { username: "" }],
  })
    .select({ _id: 1, fullName: 1, username: 1 })
    .sort({ _id: 1 })
    .lean();

  const existing = await Account.find({ username: { $exists: true, $ne: null } })
    .select({ username: 1 })
    .lean();
  const taken = new Set(
    existing
      .map((a) => (typeof a.username === "string" ? a.username.trim().toLowerCase() : ""))
      .filter(Boolean),
  );

  const assignments: Array<{ userId: string; username: string }> = [];
  let updated = 0;
  let skipped = 0;

  for (const acc of accounts) {
    if (typeof acc.username === "string" && acc.username.trim()) {
      skipped += 1;
      continue;
    }
    const candidate = await allocateUniqueUsername(acc.fullName || "learner", async (name) => {
      if (taken.has(name)) return true;
      const found = await Account.exists({ username: name });
      return Boolean(found);
    });
    taken.add(candidate);
    assignments.push({ userId: String(acc._id), username: candidate });

    if (apply) {
      const res = await Account.updateOne(
        { _id: acc._id, $or: [{ username: { $exists: false } }, { username: null }, { username: "" }] },
        { $set: { username: candidate } },
      );
      if (res.modifiedCount > 0) updated += 1;
      else skipped += 1;
    }
  }

  return {
    scanned: accounts.length,
    updated,
    skipped,
    dryRun: !apply,
    assignments,
  };
}

const isCli = process.argv[1]?.endsWith("backfill-usernames.ts") || process.argv[1]?.endsWith("backfill-usernames.js");
if (isCli) {
  const apply = process.argv.includes("--apply");
  const envArg = process.argv.find((a) => a.startsWith("--env-file="))?.slice("--env-file=".length);
  const envFile = envArg ?? (existsSync(".env.cloud-development.local") ? ".env.cloud-development.local" : ".env");
  dotenv.config({ path: envFile, override: true });

  const uri = setting("MONGODB_URI");
  const dbName = authDatabaseName(uri, process.env.NODE_ENV);
  mongoose.set("autoCreate", apply);
  mongoose.set("autoIndex", apply);
  await mongoose.connect(uri, {
    dbName,
    autoIndex: apply,
    autoCreate: apply,
  });
  try {
    const result = await backfillMissingUsernames({ apply });
    console.log(
      JSON.stringify({
        dryRun: result.dryRun,
        database: dbName,
        scanned: result.scanned,
        updated: result.updated,
        skipped: result.skipped,
        sampleCount: result.assignments.length,
      }),
    );
  } finally {
    await mongoose.disconnect();
  }
}
