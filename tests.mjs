import { authDatabaseName } from "./dist/auth-database.js";
import { parseEnv } from "node:util";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawn, execFileSync } from "node:child_process";
import { setTimeout as wait } from "node:timers/promises";
import { MongoMemoryReplSet } from "mongodb-memory-server-core";
import { chromium } from "playwright-core";
import { createServer } from "node:net";

test("local auth and Arena templates agree on the central issuer and JWKS endpoint", () => {
  const auth = parseEnv(readFileSync(new URL("./.env.example", import.meta.url), "utf8"));
  const arena = parseEnv(readFileSync(new URL("../devcraft-debug-arena-backend/.env.example", import.meta.url), "utf8"));
  assert.equal(auth.PORT, "5006");
  assert.equal(auth.AUTH_ISSUER, "https://localhost:5006");
  assert.equal(arena.AUTH_ISSUER, auth.AUTH_ISSUER);
  assert.equal(arena.AUTH_JWKS_URL, auth.AUTH_ISSUER + "/.well-known/jwks.json");
});

test("MongoDB validation accepts replica-set seed lists and SRV URIs", () => {
  const seeds = "mongodb://user:pass%40word@a.example:27017,b.example:27018";
  const srv = "mongodb+srv://user:pass%40word@cluster.example";
  for (const prefix of [seeds, srv]) {
    const uri = prefix + "/devcraft_auth?authSource=admin&tls=true";
    assert.equal(authDatabaseName(uri, "production"), "devcraft_auth");
    for (const path of [
      "/other", "/", "/devcraft_auth_test", "/other?dbName=devcraft_auth",
      "/devcraft_auth?DBNAME=other",
    ]) {
      assert.throws(() => authDatabaseName(prefix + path, "production"), /Dedicated auth database required/);
    }
    assert.equal(authDatabaseName(prefix + "/devcraft_auth_test1", "test"), "devcraft_auth_test1");
    assert.throws(() => authDatabaseName(prefix + "/other", "test"), /Dedicated auth database required/);
  }
});

test("malformed credential-bearing MongoDB URIs produce a sanitized error", () => {
  const uri = "mongodb+srv://private-user:private-password@a.example,b.example/devcraft_auth";
  assert.throws(() => authDatabaseName(uri, "production"), {
    message: "Invalid MongoDB connection string.",
  });
});

async function port() {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const value = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return value;
}
test(
  "real browser signup, Arena access, session rotation, login and logout",
  { timeout: 180000 },
  async (t) => {
    const temp = mkdtempSync(join(tmpdir(), "devcraft-test-"));
    const children = [];
    let browser, db;
    t.after(async () => {
      await browser?.close();
      for (const child of children) child.kill();
      await db?.stop();
      rmSync(temp, { recursive: true, force: true });
    });
    const arena = resolve("../devcraft-debug-arena-backend"),
      frontend = resolve("../devcraft");
    const cached = join(
      arena,
      ".npm-cache/mongodb-binaries/mongod-x64-win32-7.0.24.exe",
    );
    const systemBinary =
      process.env.MONGOMS_SYSTEM_BINARY ||
      (existsSync(cached) ? cached : undefined);
    db = await MongoMemoryReplSet.create({
      binary: { version: "7.0.24", systemBinary },
      replSet: { count: 1 },
    });
    const openssl =
      process.env.OPENSSL ||
      (process.platform === "win32"
        ? "C:/Program Files/Git/usr/bin/openssl.exe"
        : "openssl");
    const key = join(temp, "tls.key"),
      cert = join(temp, "cert.pem"),
      sign = join(temp, "sign.pem");
    execFileSync(
      openssl,
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout",
        key,
        "-out",
        cert,
      ],
      { stdio: "ignore" },
    );
    execFileSync(openssl, ["genpkey", "-algorithm", "RSA", "-out", sign], {
      stdio: "ignore",
    });
    const authPort = await port(),
      webPort = await port(),
      arenaPort = await port();
    const origin = "http://localhost:" + webPort,
      issuer = "https://localhost:" + authPort,
      arenaUrl = "http://localhost:" + arenaPort;
    function start(args, env, cwd = temp) {
      const child = spawn(process.execPath, args, {
        cwd,
        windowsHide: true,
        env: {
          ...process.env,
          NODE_ENV: "test",
          NODE_EXTRA_CA_CERTS: cert,
          ...env,
        },
        stdio: "ignore",
      });
      children.push(child);
    }
    const config = { AUTH_ISSUER: issuer, AUTH_AUDIENCE: "devcraft-arena" };
    start([resolve("dist/server.js")], {
      ...config,
      PORT: authPort,
      MONGODB_URI: db.getUri("devcraft_auth_test"),
      FRONTEND_ORIGIN: origin,
      TLS_KEY_FILE: key,
      TLS_CERT_FILE: cert,
      JWT_PRIVATE_KEY_FILE: sign,
    });
    start([join(arena, "dist/server.js")], {
      ...config,
      PORT: arenaPort,
      EVALUATOR_IMAGE: process.env.EVALUATOR_IMAGE || "devcraft-arena-evaluator:local",
      EVALUATOR_MODE: "docker",
      MONGO_URI: db.getUri("devcraft_debug_arena"),
      FRONTEND_URL: origin,
      AUTH_JWKS_URL: issuer + "/.well-known/jwks.json",
      AUTH_ALGORITHMS: "RS256",
      AUTH_ROLES_CLAIM: "roles",
      AUTH_SCOPES_CLAIM: "scope",
      AUTH_LEARNER_ROLES: "student",
      AUTH_LEARNER_SCOPES: "arena:play",
    });
    start(
      [
        join(frontend, "node_modules/vite/bin/vite.js"),
        "--port",
        String(webPort),
        "--strictPort",
      ],
      { CENTRAL_AUTH_URL: issuer, VITE_ARENA_API_URL: arenaUrl },
      frontend,
    );
    for (const url of [
      origin,
      arenaUrl + "/api/auth/me",
      origin + "/api/auth/me",
    ]) {
      let ready = false;
      for (let i = 0; i < 150; i++) {
        try {
          const r = await fetch(url);
          if (r.ok || r.status === 401) {
            ready = true;
            break;
          }
        } catch {}
        await wait(200);
      }
      assert.ok(ready, "service startup " + url);
    }
    browser = await chromium.launch({
      channel: process.env.TEST_BROWSER_CHANNEL || "msedge",
      headless: true,
    });
    const page = await browser.newPage();
    await page.goto(origin + "/arena");
    await page.waitForURL("**/login?**");
    await page.goto(origin + "/signup?redirect=%2Farena");
    const email = "Student@example.test",
      password = "disposable-test-password";
    const inputs = page.locator("form input");
    for (const [index, value] of [
      "Test",
      "Student",
      "123456789",
      email,
      password,
      password,
    ].entries())
      await inputs.nth(index).fill(value);
    await page.locator("button[type=submit]").click();
    await page.waitForURL("**/arena");
    const token = await page.evaluate(() =>
      sessionStorage.getItem("devcraft_access_token"),
    );
    assert.ok(token);
    for (const path of [
      "/api/auth/me",
      "/api/v1/arena/sessions",
      "/api/v1/arena/me/xp",
      "/api/v1/arena/me/badges",
      "/api/v1/leaderboards/weekly",
    ]) {
      const r = await fetch(arenaUrl + path, {
        headers: { Authorization: "Bearer " + token },
      });
      assert.equal(r.status, 200, path);
    }
    const headers = {
      Origin: origin,
      "Content-Type": "application/json",
      "X-DevCraft-Request": "1",
    };
    function post(path, body, extra = {}) {
      return fetch(origin + "/api/auth/" + path, {
        method: "POST",
        headers: { ...headers, ...extra },
        body: JSON.stringify(body),
      });
    }
    assert.equal(
      (
        await post("register", {
          email: email.toLowerCase(),
          password,
          fullName: "Repeat",
        })
      ).status,
      409,
    );
    assert.equal(
      (
        await post("register", {
          email,
          password,
          fullName: "Repeat",
          role: "admin",
        })
      ).status,
      400,
    );
    assert.equal(
      (await post("login", { email, password: "wrong" })).status,
      401,
    );
    assert.equal(
      (await post("refresh", {}, { Origin: "https://other.test" })).status,
      403,
    );
    const initial = (await page.context().cookies()).find(
      (c) => c.name === "__Host-devcraft_refresh",
    );
    assert.ok(initial?.httpOnly && initial.secure);
    const refreshed = page.waitForResponse(
      (r) => r.url().endsWith("/api/auth/refresh") && r.status() === 200,
    );
    await page.reload();
    await refreshed;
    assert.equal(
      (
        await post(
          "refresh",
          {},
          { Cookie: initial.name + "=" + initial.value },
        )
      ).status,
      401,
    );
    await page.getByRole("button", { name: "Account menu" }).click();
    await page.getByText("Sign Out", { exact: true }).click();
    await page.waitForURL("**/login");
    await page.goto(origin + "/dashboard");
    await page.waitForURL("**/login?**");
    await page.locator("#login-email").fill(email);
    await page.locator("#login-password").fill(password);
    await page.locator("button[type=submit]").click();
    await page.waitForURL("**/dashboard");
  },
);
