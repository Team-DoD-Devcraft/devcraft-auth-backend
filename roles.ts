export const SUPPORTED_ROLES = ["student", "mentor", "admin"] as const;
export type Role = (typeof SUPPORTED_ROLES)[number];

export class InvalidRoleError extends Error {
  constructor(message = "Invalid account role.") {
    super(message);
    this.name = "InvalidRoleError";
  }
}

export function isSupportedRole(value: unknown): value is Role {
  return typeof value === "string" && (SUPPORTED_ROLES as readonly string[]).includes(value);
}

export function validateRolesArray(raw: unknown): Role[] {
  if (!Array.isArray(raw)) {
    throw new InvalidRoleError("Roles must be an array.");
  }
  const seen = new Set<Role>();
  const result: Role[] = [];
  for (const entry of raw) {
    if (!isSupportedRole(entry)) {
      throw new InvalidRoleError("Unsupported role value.");
    }
    if (!seen.has(entry)) {
      seen.add(entry);
      result.push(entry);
    }
  }
  return result;
}

export function resolveAccountRoles(user: {
  roles?: unknown;
  role?: unknown;
}): Role[] {
  // Once an account has an explicit roles array (even empty), never fall back
  // to the legacy single role field so revoked privileges cannot reappear.
  if (Array.isArray(user.roles)) {
    return validateRolesArray(user.roles);
  }
  if (user.roles !== undefined && user.roles !== null) {
    throw new InvalidRoleError("Malformed roles field.");
  }
  if (user.role === undefined || user.role === null) {
    return [];
  }
  if (!isSupportedRole(user.role)) {
    throw new InvalidRoleError("Unsupported legacy role value.");
  }
  return [user.role];
}

export function hasRole(
  user: { roles?: unknown; role?: unknown },
  role: Role,
): boolean {
  try {
    return resolveAccountRoles(user).includes(role);
  } catch {
    return false;
  }
}

export function primaryRole(roles: readonly Role[]): Role | null {
  if (roles.includes("admin")) return "admin";
  if (roles.includes("mentor")) return "mentor";
  return roles[0] ?? null;
}

export function tokenScopeForRoles(roles: readonly Role[]): string {
  return roles.includes("student") ? "arena:play" : "";
}
