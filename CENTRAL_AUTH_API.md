# DevCraft Central Authentication API & Contract

## 1. JWT & JWKS Contract
- **Signing**: RS256 (`>= 2048`-bit RSA private key, `kid` via JWK thumbprint)
- **JWKS Endpoint**: `GET /.well-known/jwks.json`
- **Health / Readiness**: `GET /api/auth/health`, `GET /api/auth/ready`
- **Access Token Lifetime**: 5 minutes (`exp`)
- **Claims**:
  - `sub`: Immutable MongoDB `Account._id`
  - `iss`: Configured `AUTH_ISSUER`
  - `aud`: Configured `AUTH_AUDIENCE`
  - `roles`: Validated array of `("student" | "mentor" | "admin")[]`
  - `scope`: `"arena:play"` when `"student"` is in `roles`, otherwise `""`
  - `username`: Normalized lowercase Central Auth username (when present on `Account`)
- **Refresh Cookie**: `__Host-devcraft_refresh` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`), rotated on every `/api/auth/refresh`, bound to `Account.tokenEpoch`.

## 2. Student Authentication Endpoints
- `POST /api/auth/register`: Creates unverified Student account (`email`, `password`, `confirmPassword`, `terms: true`, `fullName`, `contactNumber`, optional `username`). Automatically allocates unique `username` if omitted. Sends 6-digit OTP + `/verify-email` link. Returns `201 { status: "pending_verification", email, delivery }`.
- `POST /api/auth/verify-email`: Verifies 6-digit Student OTP (`{ email, code }`). Returns `200 { status: "active" }`.
- `POST /api/auth/resend-verification`: Rate-limited (60s cooldown, max 5/hour), anti-enumeration `202`.
- `POST /api/auth/login`: Authenticates verified, non-suspended accounts; sets refresh cookie and returns `{ accessToken, user }`.
- `POST /api/auth/refresh`: Rotates refresh cookie and returns fresh `{ accessToken, user }` if `canLogin(user)` and `tokenEpoch` matches.
- `POST /api/auth/logout`: Revokes current refresh session and clears cookie (`204`).
- `GET /api/auth/me`: Bearer-authenticated profile lookup (`{ user }`).
- `POST /api/auth/forgot-password` / `POST /api/auth/reset-password`: Anti-enumeration `202`, single-use 15m token, increments `tokenEpoch` and revokes all refresh sessions on reset.

## 3. Mentor Application & Invitation Endpoints
- `POST /api/auth/mentor/apply` (alias `POST /api/auth/mentor-applications`): Public, rate-limited application-only submission. Accepts profile fields, `expertise[]`, `experience`, `terms: true`, and base64 PDF `cv` (<= 5 MB, 1–100 pages). **Does not** accept `password` or create `Account`/`Session`. Stores PDF in private storage (`CV_STORAGE_DIR` / `uploads/mentor-cvs`). Returns `201 { status: "pending", applicationRef }`.
- `GET /api/auth/mentor/invitations/validate?token=...` (alias `GET /api/auth/mentor-invitations/validate`): Validates 64-hex invitation token without disclosing whether an `Account` exists. Returns `{ valid: true, applicationRef, applicantName, maskedEmail, expiresAt }`.
- `POST /api/auth/mentor/invitations/complete` (alias `POST /api/auth/mentor-registration/complete`):
  - `mode: "register"`: Creates 1 `Account` (`roles: ["mentor"]`, `emailVerified: true`), consumes invitation atomically. Returns `409 ACCOUNT_EXISTS_LINK_REQUIRED` if an account already exists for that email.
  - `mode: "link"`: Requires Bearer-authenticated existing Student account matching `emailNormalized` (`!suspended`, `emailVerified !== false`). Atomically adds `"mentor"` to `roles[]` while preserving `sub`, `username`, `"student"` role, and `hash`.
- `POST /api/auth/mentor/verify` & `POST /api/auth/mentor/resend`: Retired (`410 Gone`).

## 4. Admin Endpoints (Bearer Admin JWT Required)
- `GET /api/auth/admin/mentors` (alias `/api/auth/admin/mentor-applications`): Paginated list (`status`, `invitationStatus`, `search`, `page`).
- `GET /api/auth/admin/mentors/:id` (alias `/api/auth/admin/mentor-applications/:id`): Full application details, `reviewHistory`, and `invitation` state.
- `GET /api/auth/admin/mentors/:id/cv` (alias `/api/auth/admin/mentor-applications/:id/cv`): Audited private PDF download (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox`).
- `POST /api/auth/admin/mentors/:id/start-review`: Transitions `pending` -> `under_review` and records reviewer/notes.
- `POST /api/auth/admin/mentors/:id/decision` (aliases `/approve`, `/reject`): Transitions `pending`/`under_review` -> `approved` (creates 72h `MentorInvitation` + sends email) or `rejected` (requires `reason`).
- `POST /api/auth/admin/mentors/:id/resend` (alias `/resend-invitation`): Rotates active invitation token and resends email (60s cooldown).
- `POST /api/auth/admin/mentors/:id/revoke-invitation`: Revokes unused active invitation.
- `GET /api/auth/admin/accounts`: Paginated/searchable account list.
- `POST /api/auth/admin/accounts/:id/suspend`: Suspends/unsuspends account (last-admin & self-suspension protected, revokes refresh sessions).
- `POST /api/auth/admin/accounts/:id/roles`: Updates `roles[]` (last-admin protected, revokes sessions on role removal, blocks granting `mentor` outside invitation workflow).

## 5. Known Downstream Limitation
- Downstream services validate 5-minute RS256 JWTs statelessly via JWKS. Suspending an account or revoking a role immediately revokes all refresh sessions (`tokenEpoch`), but already-issued access tokens remain valid until their 5-minute `exp`.
