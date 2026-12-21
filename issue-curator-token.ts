import "dotenv/config";
import { readFileSync } from "node:fs";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { calculateJwkThumbprint, SignJWT } from "jose";

function setting(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error("Missing " + name);
  return value;
}

const issuer = setting("AUTH_ISSUER");
const audience = setting("AUTH_AUDIENCE");
const privateKey = createPrivateKey(readFileSync(setting("JWT_PRIVATE_KEY_FILE")));
if (
  privateKey.asymmetricKeyType !== "rsa" ||
  (privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048
) {
  throw new Error("RSA key (>= 2048 bits) required");
}

const publicKey = createPublicKey(privateKey);
const jwk = publicKey.export({ format: "jwk" });
const kid = await calculateJwkThumbprint(jwk);

const subject = process.env.CURATOR_SUBJECT?.trim() || "arena-curator";
const ttlMinutesRaw = Number(process.env.CURATOR_TTL_MINUTES || "5");
if (!Number.isFinite(ttlMinutesRaw) || ttlMinutesRaw < 1 || ttlMinutesRaw > 15) {
  throw new Error("CURATOR_TTL_MINUTES must be between 1 and 15.");
}

const token = await new SignJWT({
  roles: ["curator"],
  scope: "arena:curate",
})
  .setProtectedHeader({ alg: "RS256", kid })
  .setSubject(subject)
  .setIssuer(issuer)
  .setAudience(audience)
  .setIssuedAt()
  .setExpirationTime(`${Math.floor(ttlMinutesRaw)}m`)
  .sign(privateKey);

process.stdout.write(token + "\n");
