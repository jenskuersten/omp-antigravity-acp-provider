import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test, { type TestContext } from "node:test";
import { registerOmpAdapter } from "../extension/index.ts";
import { keychain, secretService, type OmpCommandContext } from "../extension/auth-sync.ts";

async function statusFixture(t: TestContext, cli = false) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "omp-status-readonly-"));
  const state = path.join(root, "agent", "antigravity-acp-provider");
  const gemini = path.join(root, "gemini");
  const bin = path.join(root, "bin");
  const keys = ["HOME", "USERPROFILE", "PATH", "Path", "GEMINI_HOME", "GEMINI_API_KEY", "AGY_ACP_BIN", "PI_CODING_AGENT_DIR", "PI_CONFIG_DIR"] as const;
  const previous = new Map(keys.map(key => [key, process.env[key]]));
  const previousKeychain = keychain.present;
  const previousSecretService = secretService.present;
  const hooks = new Map<string, (event: unknown, ctx: OmpCommandContext) => unknown>();
  const notices: string[] = [];
  const ctx: OmpCommandContext = { ui: { notify: text => { notices.push(text); } } };
  t.after(async () => {
    try {
      await hooks.get("session_shutdown")?.({}, ctx);
    } finally {
      keychain.present = previousKeychain;
      secretService.present = previousSecretService;
      for (const key of keys) {
        const value = previous.get(key);
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  fs.mkdirSync(state, { recursive: true });
  fs.mkdirSync(bin);
  fs.mkdirSync(path.join(gemini, "antigravity-cli"), { recursive: true });
  fs.writeFileSync(path.join(gemini, "antigravity-cli", "antigravity-oauth-token"), JSON.stringify({ token: { refresh_token: "fixture-cli-refresh" } }));
  fs.writeFileSync(path.join(state, "config.json"), JSON.stringify({ permissions: "default", runtimeSource: "auto" }));
  if (cli) fs.writeFileSync(path.join(bin, "agy"), '#!/bin/sh\n[ "$1" = acp ] && [ "$2" = --version ] || exit 1\nprintf "1.5.3\\n"\n', { mode: 0o755 });
  process.env.HOME = root;
  process.env.USERPROFILE = root;
  process.env.GEMINI_HOME = gemini;
  process.env.PATH = bin;
  delete process.env.Path;
  delete process.env.GEMINI_API_KEY;
  delete process.env.AGY_ACP_BIN;
  process.env.PI_CODING_AGENT_DIR = path.dirname(state);
  delete process.env.PI_CONFIG_DIR;
  keychain.present = async () => false;
  secretService.present = async () => false;
  let command: ((args: string, ctx: OmpCommandContext) => Promise<void>) | undefined;
  let login: (() => Promise<unknown>) | undefined;
  await registerOmpAdapter({
    on: (name, handler) => { hooks.set(name, handler); },
    registerTool() {},
    registerProvider: (_name, value) => {
      assert.ok(value && typeof value === "object" && "oauth" in value);
      const oauth = value.oauth;
      assert.ok(oauth && typeof oauth === "object" && "login" in oauth);
      const invokeLogin = oauth.login;
      assert.ok(typeof invokeLogin === "function");
      login = () => Promise.resolve(invokeLogin({}));
    },
    registerCommand: (_name, value) => { command = value.handler; },
  }, state, () => { throw new Error("Status must not start ACP"); });
  assert.ok(command);
  assert.ok(login);
  return { root, state, gemini, notices, command: (args: string) => command!(args, ctx), login };
}

function filesUnder(directory: string): Array<[string, string | null]> {
  const files: Array<[string, string | null]> = [];
  for (const entry of fs.readdirSync(directory, { recursive: true, withFileTypes: true })) {
    const file = path.join(entry.parentPath, entry.name);
    files.push([path.relative(directory, file), entry.isFile() ? fs.readFileSync(file, "utf8") : null]);
  }
  return files.sort(([left], [right]) => left.localeCompare(right));
}

// Isolate mutable auth/runtime state, and set HOME before process startup:
// Bun caches os.homedir(), so changing process.env.HOME inside a test is too late.
if (process.env.OMP_STATUS_READONLY_TEST_CHILD === "1") {
  test("status inspects CLI readiness without copying tokens, writing runtime records or pinning inference", { skip: process.platform === "win32" }, async t => {
    const fixture = await statusFixture(t, true);
    const before = filesUnder(fixture.root);
    await fixture.command("status");
    assert.match(fixture.notices.at(-1)!, /Login:\s+ready\b/);
    assert.deepEqual(filesUnder(fixture.root), before);
    assert.equal(fs.existsSync(path.join(fixture.gemini, "antigravity-acp")), false);
    fs.writeFileSync(path.join(fixture.state, "config.json"), JSON.stringify({ permissions: "default", runtimeSource: "managed" }));
    await fixture.command("status");
    assert.match(fixture.notices.at(-1)!, /Runtime warning:.*managed ACP runtime is missing/);
    await assert.rejects(fixture.login(), /managed ACP runtime is missing/);
  });

  test("status reports missing or invalid runtime selections without mutating state", async t => {
    const fixture = await statusFixture(t);
    for (const source of ["cli", "managed", "invalid"]) {
      fs.writeFileSync(path.join(fixture.state, "config.json"), JSON.stringify({ permissions: "default", runtimeSource: source }));
      const before = filesUnder(fixture.root);
      await fixture.command("status");
      assert.match(fixture.notices.at(-1)!, /Login:\s+unknown · runtime unavailable/);
      assert.match(fixture.notices.at(-1)!, /Runtime warning:.*runtimeSource/);
      assert.deepEqual(filesUnder(fixture.root), before);
    }
  });

  test("status with no installed runtime does not install or persist a selection", async t => {
    const fixture = await statusFixture(t);
    const before = filesUnder(fixture.root);
    process.env.GEMINI_API_KEY = "fixture-api-key";
    await fixture.command("");
    assert.match(fixture.notices.at(-1)!, /Antigravity ACP \(OMP adapter\)/);
    assert.match(fixture.notices.at(-1)!, /Login:\s+unknown · runtime unavailable/);
    assert.match(fixture.notices.at(-1)!, /Runtime warning:.*No ACP runtime is installed/);
    assert.deepEqual(filesUnder(fixture.root), before);
  });

  test("status distinguishes credential inspection failure from runtime availability", { skip: process.platform === "win32" }, async t => {
    const fixture = await statusFixture(t, true);
    fs.rmSync(path.join(fixture.gemini, "antigravity-cli", "antigravity-oauth-token"));
    keychain.present = async () => { throw new Error("credential store unavailable"); };
    const before = filesUnder(fixture.root);
    await fixture.command("status");
    const notice = fixture.notices.at(-1)!;
    assert.match(notice, /Login:\s+unknown · credential inspection failed/);
    assert.match(notice, /Auth warning:.*credential store unavailable/);
    assert.doesNotMatch(notice, /runtime unavailable|Runtime warning:/);
    assert.deepEqual(filesUnder(fixture.root), before);
  });
} else {
  test("status runtime inspection stays read-only in an isolated profile", () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "omp-status-home-"));
    try {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        OMP_STATUS_READONLY_TEST_CHILD: "1",
      };
      delete env.NODE_TEST_CONTEXT;
      const result = spawnSync(process.execPath, [
        ...(process.versions.bun ? ["test"] : ["--experimental-transform-types", "--test"]),
        fileURLToPath(import.meta.url),
      ], { env, encoding: "utf8", timeout: 10_000 });
      assert.ifError(result.error);
      assert.equal(result.status, 0, result.stdout + result.stderr);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
}
