# DevCraft central authentication

Use Node.js 24 and a local MongoDB replica set listening on 127.0.0.1:27017. The three repositories must be siblings for the integration test. The auth service selects devcraft_auth exclusively. The test uses a fresh replica set with separate databases and ephemeral credentials. No challenge seeding is required.

## Local startup on Windows

Run these commands from the University_projects directory. Install dependencies with npm ci in each repository first. Run each application in its own PowerShell terminal. The following one-time key setup uses OpenSSL from Git for Windows. Keep the keys directory accessible only to your account.

```powershell
cd devcraft-auth-backend
if (Test-Path keys) { throw 'Existing keys directory. Use the existing keys or select new paths.' }
mkdir keys
$openssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
& $openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out keys/signing.pem
& $openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout keys/localhost-key.pem -out keys/localhost.pem
```

**Terminal 1 · central authentication**

```powershell
cd devcraft-auth-backend
npm run build
node --env-file=.env.example dist/server.js
```

**Terminal 2 · Debug Arena**

```powershell
cd devcraft-debug-arena-backend
$env:NODE_EXTRA_CA_CERTS = (Resolve-Path ../devcraft-auth-backend/keys/localhost.pem).Path
$env:MONGO_URI = 'mongodb://127.0.0.1:27017/devcraft_debug_arena?replicaSet=rs0'
npm run build
$arenaServer = (Resolve-Path dist/server.js).Path
$arenaConfig = (Resolve-Path .env.example).Path
Push-Location $env:TEMP
try { node "--env-file=$arenaConfig" $arenaServer } finally { Pop-Location }
```

**Terminal 3 · frontend**

```powershell
cd devcraft
$env:NODE_EXTRA_CA_CERTS = (Resolve-Path ../devcraft-auth-backend/keys/localhost.pem).Path
$env:VITE_ARENA_API_URL = 'http://localhost:5003'
npm run dev -- --port 5173 --strictPort
```

Open http://localhost:5173. Use the same hostname throughout. Vite proxies /api/auth to CENTRAL_AUTH_URL (default https://localhost:5006). Arena's own /api/auth/me is addressed directly on its API origin. Browsers must support Web Locks and secure localhost cookies.

## HTTP API

Send JSON to POST routes with the exact configured Origin and X-DevCraft-Request set to 1. Browser sessions use a Secure, HttpOnly, SameSite=Strict, host-only cookie. The browser receives a five-minute RS256 token. The signed subject is the immutable MongoDB account ID. The absolute refresh lifetime is seven days and each successful refresh atomically replaces its stored digest.

| Method | Path | Input and success |
| --- | --- | --- |
| POST | /api/auth/register | email, password (12–256 characters), fullName, optional contactNumber. Creates a student and returns accessToken and user. |
| POST | /api/auth/login | email and password. Returns accessToken and user. |
| POST | /api/auth/refresh | Empty JSON object and refresh cookie. Returns accessToken and user with a rotated cookie. |
| GET | /api/auth/me | Bearer access token. Returns user containing subject, email, fullName and role. |
| POST | /api/auth/logout | Empty JSON object and refresh cookie. Revokes this refresh session and expires the cookie. Issued access tokens expire within five minutes. |
| GET | /.well-known/jwks.json | Public RSA verification key and kid. |

Errors include 400 for invalid input, 401 for failed authentication, 403 for origin or CSRF checks, 409 for an existing normalized email, and 429 for the per-IP rate limit. Only the student role with arena:play maps to Arena learner. Curator, admin, mentor and service privileges have no public issuance path. Mentor enrollment uses the approval and email verification lifecycle described in [Phase 1 onboarding](MENTOR_AUTH_PHASE1.md). OAuth and password recovery are disabled.

## Deployment configuration

Use PORT, MONGODB_URI, AUTH_ISSUER, AUTH_AUDIENCE, FRONTEND_ORIGIN, JWT_PRIVATE_KEY_FILE, TLS_KEY_FILE and TLS_CERT_FILE from .env.example. Set NODE_ENV=production, a public HTTPS issuer, an exact HTTPS frontend origin and a trusted TLS certificate. Configure the frontend HTTPS origin to reverse proxy /api/auth to this service, preserving Origin and Set-Cookie. Forward Arena requests and sockets to their separate HTTPS origin. Set VITE_ARENA_API_URL at frontend build time. Set FRONTEND_URL and the AUTH_* settings in the Arena template, matching the deployed issuer, audience and HTTPS JWKS endpoint. Keep privileged role mappings empty until separately provisioned.

Create a new Atlas database user with readWrite on devcraft_auth only, restrict the network allowlist and supply its fresh URI from server-side secret storage. Keep keys outside application images and source control. Run a single auth instance with the built-in rate limiter or apply a shared rate limit at ingress for multiple instances. TLS termination must protect both browser and upstream traffic.

## Verification

With all dependencies installed and Edge, Git OpenSSL and a MongoDB binary available, build both backends and run npm test in this repository. Override OPENSSL, MONGOMS_SYSTEM_BINARY or TEST_BROWSER_CHANNEL as needed. The suite starts all three services on disposable ports, uses a temporary TLS trust anchor, and closes the browser and replica set on completion. Run npm test, npm run typecheck and npm run build in Arena. Run npm test, npm run lint, npx tsc --noEmit and npm run build in the frontend.

## Mentor onboarding

See [MENTOR_AUTH_PHASE1.md](MENTOR_AUTH_PHASE1.md) for the application/review API, private CV storage, email transport configuration, operator-only admin provisioning, verification evidence and outstanding deployment review items.
