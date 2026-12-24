# Phase 1: mentor authentication and onboarding

## Implementation and data flow

The existing Central Auth service owns all identities. A mentor application creates an Account with role `mentor` and embedded application status `pending`; it does not create a session. An administrator reviews the application and private CV. Approval records the reviewer and timestamp, sets `approved`, and sends an email verification code. Successful verification atomically changes the status to `active`. Only then does the existing login endpoint create a refresh session and issue its normal RS256 access token.

Student signup/login, account IDs, JWT `sub`, issuer, audience, signing key, JWKS, refresh rotation and logout remain in place. Existing accounts without a persisted role are interpreted as students. Student tokens retain `roles: ["student"]` and `scope: "arena:play"`. Mentor/admin tokens carry only their respective role and an empty learner scope. The Arena backend is unchanged.

Frontend routes:

- `/mentor/signup`: validated application and PDF upload.
- `/mentor/confirmation`: pending review confirmation.
- `/mentor/verify`: OTP entry, controlled resend and success state.
- `/mentor`: authenticated, mentor-only account landing area.
- `/admin/mentors`: authenticated admin review, search, status filters, pagination, CV download, decisions and resending.
- `/login`: common login for all roles; pending/rejected/approved status is disclosed only after successful password validation. Rejection reasons appear here. Role-specific redirects follow successful login.

The existing student application shell and Arena provider are mounted only for students. Mentor session/business tools are not represented as implemented; their later service integration is outside this phase.

## Schema

`Account` remains the identity collection and keeps its existing `_id`, email, fullName, contactNumber and password hash. Added:

- `role`: student (default), mentor or admin. Public signup cannot choose it.
- `application`: first/last name, professional title, organization, qualifications, experience, expertise, biography, portfolio URL and terms acceptance timestamp.
- Application state and audit fields: status, submittedAt, reviewedAt, reviewer (Account ObjectId), rejectionReason and verifiedAt.
- Private `application.cv`: PDF bytes, excluded from normal queries. At 5 MB maximum this fits within MongoDB's document size limit. It persists with the authentication database; no public storage route or URL exists.
- Verification controls: otpDigest (excluded from normal queries), otpExpires, otpAttempts, resendAfter, sendWindow, sendCount and delivery status.

Password hashes are now excluded by default and explicitly selected only for password login. Unique normalized email still prevents both duplicate applications and accidental student-to-mentor upgrades. Application state and identity share one document, allowing atomic activation without a multi-document transaction. No migration or modification of existing IDs is required. MongoDB storage/backups must be persistent and access-controlled in deployment.

## API additions

All POST requests require JSON, the exact configured Origin and `X-DevCraft-Request: 1`. All admin routes additionally require a valid Central Auth bearer token and a current database role of admin.

| Method | Path (under `/api/auth`) | Behavior |
| --- | --- | --- |
| POST | `/mentor/apply` | Application fields, password/confirmPassword, terms=true, expertise array, integer experience, base64 PDF in cv; returns 201/pending. Maximum request body 7 MB, decoded PDF 5 MB. |
| POST | `/mentor/verify` | email and six-digit code; returns active or generic invalid/expired/exhausted error. |
| POST | `/mentor/resend` | email; generic 202 response regardless of eligibility, avoiding public status enumeration. |
| GET | `/admin/mentors` | Optional status, literal search and zero-based page; 25 results plus total. No CV, password hash or OTP digest. |
| GET | `/admin/mentors/:id/cv` | Private PDF attachment with no-store, nosniff and sandbox headers. |
| POST | `/admin/mentors/:id/decision` | decision=approved/rejected, mandatory reason for rejection; one decision per pending application. Returns delivery status for approval. |
| POST | `/admin/mentors/:id/resend` | Eligible approved account only; 429 when restricted, 503 on mail failure. |

Existing login returns 403 with application status/reason for a correctly authenticated but inactive mentor. It issues no session. Refresh and `/me` also enforce mentor activation.

## Security controls

- Server-only role assignment; administrators are provisioned by an operator, never via public registration.
- Backend administrator checks re-read the database role. UI guards supplement, rather than replace, these checks.
- PDF header/trailer and actual parsing, encrypted/malformed/empty PDFs rejected, 1-100 pages, 5 MB decoded limit. Downloads are attachments. Parsing is not malware scanning; administrators should use an updated PDF viewer.
- Existing scrypt password hashing, RS256/JWKS and secure refresh cookies are reused.
- Six-digit codes generated with Node crypto randomInt; stored as HMAC-SHA256 with a separate secret and account binding. Codes never appear in API responses, URLs or application logs.
- Ten-minute expiry; five verification attempts per issued code; one email per 60 seconds and five per hour per account. Resending replaces the previous code and resets its attempt budget. Database updates enforce these limits across processes.
- Conditional single-document approval and activation prevent duplicate decisions and activations under concurrency. Resend and verification updates are bound to the current digest.
- Delivery failure leaves the account approved but inactive, clears the failed code digest, and records delivery=failed. Administrators can retry after the cooldown. A process failure during delivery leaves a code unusable while delivery=sending; resend recovers it.
- Existing 40 requests/minute/IP authentication limiter remains. Multiple auth replicas require shared ingress rate limiting; the existing limiter is process-local.
- CSRF Origin/header checks, no-store responses, bounded bodies and strict field validation remain enforced.

## Configuration and operator setup

1. Follow README.md for the existing TLS/signing key setup and sibling repositories. Copy `.env.example` to an ignored `.env` without overwriting an existing configuration. Keep the configured database local for manual tests.
2. Set `OTP_SECRET` to a separately generated random value of at least 32 characters. For example, `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"` generates a value for your secret manager. Never commit it. Changing it invalidates outstanding codes.
3. Local mail testing: set `MAIL_TRANSPORT=file` and `DEV_MAIL_DIR=.dev-mail`. This writes RFC 822 `.eml` files locally, sends no mail, and is disabled when NODE_ENV=production. Treat captured messages as secrets; restrict directory ACLs and delete them after testing. Custom mail directories must also be excluded from source control. The transport uses Nodemailer's [stream transport](https://nodemailer.com/transports/stream).
4. For production SMTP, set `NODE_ENV=production`, `MAIL_TRANSPORT=smtp`, `MAIL_FROM_NAME`, `MAIL_FROM_EMAIL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER` and `SMTP_PASSWORD` through server-side configuration. The existing combined `MAIL_FROM` setting also works when `MAIL_FROM_EMAIL` is empty. Port 465 starts with TLS and port 587 requires STARTTLS. For Resend, use `smtp.resend.com`, port `465`, username `resend`, an API key as `SMTP_PASSWORD` and a sender address on your verified domain. [Nodemailer SMTP](https://nodemailer.com/smtp), [Resend SMTP](https://resend.com/docs/send-with-smtp)
5. Provision a NEW administrator identity with the operator-only command below. Store its unique password (16-256 characters) in a temporary file readable only by the operator. Supply only the file path, never the password, on the command line. The command uses the configured auth database and refuses an existing normalized email through its unique index; it does not upgrade existing accounts. Remove the password file securely after provisioning. Restrict database credentials and this procedure to trusted operators.

   `npm run admin:create -- admin@example.test "Administrator Name" C:/private/admin-password.txt`

6. Run `npm run build` and `npm start` in auth (dotenv loads `.env`), then start the frontend as documented. Sign in at `/login`; admins reach `/admin/mentors`. No administrator was added to a shared database by this implementation.
7. Production ingress must preserve Origin and Set-Cookie, proxy `/api/auth` to Central Auth over TLS, and permit at least a 7 MB JSON body for the application endpoint. The repository's existing frontend nginx configuration does not configure this auth upstream; configure it for your deployment as described in README.md. No new frontend environment variable is needed.

## Phase 1B local Gmail setup

Open the Git-ignored `.env.smtp.local` in the Central Auth repository. Enter the full DevCraft Gmail address in `SMTP_USER` and `MAIL_FROM_EMAIL`. Enter the Google App Password in `SMTP_PASSWORD` as one string without the display spaces. `MAIL_FROM_NAME` controls the display name and defaults to `DevCraft`. Leave `SMTP_TEST_RECIPIENT` blank until the intended mailbox is confirmed, then set it to that exact address. The local profile sends only to that recipient. [Google App Passwords](https://support.google.com/accounts/answer/185833)

The profile uses `smtp.gmail.com` on port `465` with implicit TLS, `http://localhost:5173` as the frontend origin and `devcraft_auth_smtp_local` on MongoDB at `127.0.0.1:27017`. It has its own OTP secret. Run a local MongoDB instance and use the localhost TLS and signing keys from README.md.

After confirming the recipient, run these commands in PowerShell from the Central Auth repository. Use a private temporary password file as described above. The separate profile applies to both the admin command and the server.

```powershell
$smtpConfig = (Resolve-Path -LiteralPath .env.smtp.local -ErrorAction Stop).Path
$smtpOptions = @("dotenv_config_path=$smtpConfig", "dotenv_config_override=true", "dotenv_config_quiet=true")
npm run build
npm run admin:create -- admin@example.test "Local SMTP Administrator" C:/private/admin-password.txt @smtpOptions
npm start -- @smtpOptions
```

Start Vite using the frontend terminal instructions in README.md. Use the confirmed address to submit a mentor application at `http://localhost:5173/mentor/signup`. Sign in as the local administrator to approve it at `/admin/mentors`. The approval sends the email. On the same machine, open the verification link, enter the six-digit code within ten minutes and sign in as the mentor.

### Manual Gmail result

The operator confirmed the complete local browser flow with a real Gmail message delivered through the administrator's resend action. The flow covered registration and PDF CV upload, administrator sign-in and review, approval, receipt of the verification email, opening the link and submitting the OTP, and signing in to the protected mentor workspace.

Gmail authenticated on port 465 after the NetMod VPN was disconnected. The first approval retained the approved application but blocked delivery because the application address differed from `SMTP_TEST_RECIPIENT`. Correcting that value to the approved application's address and restarting Central Auth enabled the manual resend. The automated suite uses disposable identities and file capture.

## Verification and results

The test suite uses a fresh MongoDB replica set, ephemeral signing/TLS keys, localhost ports, `.example.test` identities and an isolated file mail directory. It never opens the configured shared application database or contacts SMTP recipients. Edge/Chromium is driven by Playwright against the real Vite, auth and Arena services.

- Auth: `npm run typecheck`, `npm run build` and `npm test` passed. All nine tests passed, including the browser lifecycle and the production file-transport rejection check. Auth uses strict TypeScript checking and has no separate lint script.
- Frontend: `npx tsc --noEmit`, `npm run lint`, `npm test` and `npm run build` passed, including all 22 tests. The build still emits a large-bundle warning. The browser run also reports nested links in the shared auth layout and a scroll-container positioning warning.
- Auth full and production-only dependency audits reported zero vulnerabilities.
- Frontend production dependency audit: zero vulnerabilities. Full audit: three tooling findings (two high involving jsdom/parse5 and one moderate in postcss-selector-parser). Address separately; npm proposes a breaking jsdom upgrade for the high findings. No forced upgrades were applied.
- The pre-commit checks use Node 24.24.0.

Coverage includes successful registration, invalid and oversized CVs, terms and role validation, duplicate registration in both directions, student identity preservation, unauthorized admin list, decision and CV requests, approval, rejection reason, pending and unverified login denial, five failed OTP attempts, expiration, resend cooldown and hourly limit, delivery failure recovery, OTP reuse rejection and concurrent single activation. The browser completes the mentor approval, verification, login and session restoration flow and checks access denial for mentor Arena and admin requests. The student flow exercises signup, login, auth renewal, logout, real Arena endpoints and rendered Launchpad XP, level, badge count and rank status. Generated test passwords and OTP secrets remain in disposable test state.

Screenshots are written under ignored `test-artifacts/`: mentor-registration.png, admin-review.png, mentor-verified.png and mentor-mobile.png. These use only disposable test identities. Run `npm test` again to regenerate them; the temporary database and mail captures are removed afterward.

## Modified files and Git state

Auth: `.env.example`, `.gitignore`, `package.json`, `package-lock.json`, `tsconfig.json`, `server.ts`, `tests.mjs`, `README.md`; new `models.ts`, `mentor.ts`, `mail.ts`, `provision-admin.ts`, `MENTOR_AUTH_PHASE1.md`.

Frontend: `src/App.tsx`, `src/utils/auth.ts`, `src/utils/centralSession.ts`, `src/modules/landing/pages/Login.tsx`, `Signup.tsx`; new `MentorOnboarding.tsx` and `docs/MENTOR_AUTH_PHASE1.md`.

Both repositories are on `feature/mentor-auth-onboarding`. Auth branches from `origin/main` at `2b0e9f2`. The frontend branches from Launchpad tip `abb4095`. The refreshed `origin/develop` at `6622f96` already includes Launchpad and has separate mentor onboarding and OAuth routing changes. Reconcile the overlapping auth, session and routing changes on the integration target and repeat the browser lifecycle before merging.

All Phase 1 changes remain uncommitted for review. Nothing was committed, pushed, merged or submitted as a PR. Arena remains on develop with an unchanged working tree. The isolated integration suite exercised Arena compatibility without modifying Arena code.

## Remaining review items

Configure production SMTP with a verified sender, inject SMTP, signing and OTP secrets through server-side secret storage, provision operators, and restrict MongoDB and backups to the auth service and authorized operators. Configure ingress TLS, the exact frontend origin, the 7 MB application request limit, and a trusted proxy and ingress rate-limit policy. Review the application terms and establish a CV retention and deletion policy. Consider malware scanning before accepting public CV uploads.

The sign-out endpoint revokes the refresh session. Issued access tokens retain their five-minute lifetime. Brute-force controls include a process-local IP limit and per-code OTP limits. Review account-aware login throttling and control request concurrency at ingress for the scrypt and PDF endpoints before public rollout. Production mail deliverability and deployment still need verification.
