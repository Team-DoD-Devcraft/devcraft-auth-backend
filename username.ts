export const MIN_USERNAME_LENGTH = 3;
export const MAX_USERNAME_LENGTH = 32;

const USERNAME_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9_-]{1,30}[A-Za-z0-9])$/;
const CONSECUTIVE_SEPARATORS = /[-_]{2,}/;

export const RESERVED_USERNAMES = new Set([
  "admin",
  "administrator",
  "root",
  "system",
  "support",
  "help",
  "devcraft",
  "mentor",
  "mentors",
  "student",
  "students",
  "moderator",
  "staff",
  "official",
  "security",
  "auth",
  "api",
  "null",
  "undefined",
  "anonymous",
  "guest",
  "test",
  "arena",
  "leaderboard",
  "profile",
  "settings",
  "signup",
  "login",
  "logout",
  "verify",
  "reset",
]);

const READABLE_SUFFIXES = [
  "max",
  "hero",
  "dev",
  "pro",
  "ace",
  "nova",
  "zen",
  "bit",
  "hub",
  "lab",
];

export function normalizeUsernameInput(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  return trimmed.length ? trimmed : undefined;
}

export function validateUsername(
  raw: unknown,
): { ok: true; username: string; normalized: string } | { ok: false; error: string } {
  if (typeof raw !== "string") {
    return { ok: false, error: "Username must be a string." };
  }
  const trimmed = raw.trim();
  const normalized = trimmed.toLowerCase();
  if (
    trimmed.length < MIN_USERNAME_LENGTH ||
    trimmed.length > MAX_USERNAME_LENGTH
  ) {
    return {
      ok: false,
      error: `Username must be ${MIN_USERNAME_LENGTH} to ${MAX_USERNAME_LENGTH} characters long.`,
    };
  }
  if (!USERNAME_PATTERN.test(trimmed) || CONSECUTIVE_SEPARATORS.test(trimmed)) {
    return {
      ok: false,
      error:
        "Username may contain only letters, numbers, hyphens, and underscores, and must start and end with a letter or number.",
    };
  }
  if (RESERVED_USERNAMES.has(normalized)) {
    return { ok: false, error: "That username is reserved." };
  }
  return { ok: true, username: trimmed, normalized };
}

export function buildUsernameBase(fullName: string): string {
  const ascii = fullName
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
  const slug = ascii
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/-{2,}/g, "-");

  let base = slug.slice(0, MAX_USERNAME_LENGTH).replace(/-+$/g, "");
  if (base.length < MIN_USERNAME_LENGTH) {
    base = "learner";
  }
  if (RESERVED_USERNAMES.has(base)) {
    base = `${base.slice(0, MAX_USERNAME_LENGTH - 5)}-user`;
  }
  return base;
}

export function generateCandidateUsername(fullName: string, attempt: number): string {
  const base = buildUsernameBase(fullName);
  if (attempt === 0) {
    return base;
  }
  if (attempt <= READABLE_SUFFIXES.length) {
    const suffix = READABLE_SUFFIXES[attempt - 1]!;
    const head = base.slice(0, MAX_USERNAME_LENGTH - 1 - suffix.length).replace(/[-_]+$/g, "");
    return `${head || "learner"}-${suffix}`;
  }
  const numeric = String(attempt - READABLE_SUFFIXES.length + 19);
  const head = base.slice(0, MAX_USERNAME_LENGTH - 1 - numeric.length).replace(/[-_]+$/g, "");
  return `${head || "learner"}-${numeric}`;
}

export async function allocateUniqueUsername(
  fullName: string,
  exists: (candidate: string) => Promise<boolean>,
  maxAttempts = 100,
): Promise<string> {
  for (let i = 0; i < maxAttempts; i++) {
    const candidate = generateCandidateUsername(fullName, i);
    const check = validateUsername(candidate);
    if (!check.ok) continue;
    if (!(await exists(check.username))) {
      return check.username;
    }
  }
  const fallbackSuffix = `${Date.now().toString(36).slice(-5)}${Math.floor(Math.random() * 90 + 10)}`;
  const head = buildUsernameBase(fullName)
    .slice(0, MAX_USERNAME_LENGTH - 1 - fallbackSuffix.length)
    .replace(/[-_]+$/g, "");
  return `${head || "learner"}-${fallbackSuffix}`;
}
