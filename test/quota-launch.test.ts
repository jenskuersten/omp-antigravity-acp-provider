// The quota ACP session must spawn the same verified launch record as
// inference, never a fixture-only direct command. No real inference runs.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { registerOmpAdapter, syncAntigravityOAuthToken } from "../extension/index.ts";
import { keychain, secretService, type OmpCommandContext } from "../extension/auth-sync.ts";
import { inspectRuntimeLaunchPlan, resolveLaunchTarget, type DirectCommand } from "../extension/runtime/launch.ts";
import type { TierConnection } from "../extension/runtime.mjs";

interface QuotaUsageProvider {
  fetchUsage: (params: { signal?: AbortSignal }, ctx?: object) => Promise<{ limits: unknown[] } | null>;
}

interface CapturedConnection {
  launch?: DirectCommand;
  command?: string;
  args?: string[];
}

const quotaText = [
  "### Quota Limits",
  "- **Gemini Models**",
  "  - **weekly:** 96% remaining (resets Nov 14, 2026, 13:50 UTC)",
].join("\n");

function quotaConnection(captured: CapturedConnection[], options: ConstructorParameters<typeof TierConnection>[0]): TierConnection {
  const raw = options as unknown as Record<string, unknown>;
  captured.push({
    ...(typeof raw.launch === "object" && raw.launch !== null ? { launch: raw.launch as DirectCommand } : {}),
    ...(typeof raw.command === "string" ? { command: raw.command } : {}),
    ...(Array.isArray(raw.args) ? { args: raw.args as string[] } : {}),
  });
  const handlers = raw.handlers as { onUpdate?: (notification: unknown) => void } | undefined;
  let sessionId = "";
  const connection = {
    process: { alive: true, pid: 1, generation: 1, exited: new Promise(() => {}) },
    async initialize() { return { protocolVersion: 1, agentCapabilities: { sessionCapabilities: {} } }; },
    async authenticate() { return undefined; },
    async newSession() {
      sessionId = "quota-fixture";
      return { sessionId, models: { currentModelId: "gemini-3.8-flash", availableModels: [{ modelId: "gemini-3.8-flash", name: "Gemini 3.8 Flash" }] } };
    },
    getSessionState() { return {}; },
    async setModel() { return undefined; },
    async waitForUsageCommand() { return true; },
    async promptWithoutUsageDeltas() {
      handlers?.onUpdate?.({ sessionId, update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: quotaText } } });
      return { stopReason: "end_turn" };
    },
    async discardSession() { return undefined; },
    async close() { connection.process.alive = false; },
  };
  return connection as unknown as TierConnection;
}

for (const managedKeychain of [false, true]) {
test(managedKeychain ? "managed quota accepts an existing keychain login without an API key" : "quota ACP sessions use the verified launch record from the selected plan", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-quota-launch-"));
  const state = path.join(root, "state");
  const geminiHome = path.join(root, "gemini");
  const home = path.join(root, "home");
  const cli = managedKeychain
    ? path.join(home, ".local", "opt", "agy-acp", "current", "agy_acp_server.par")
    : path.join(root, "agy-fixture");
  await fs.mkdir(state, { recursive: true });
  await fs.mkdir(path.dirname(cli), { recursive: true });
  if (managedKeychain) await fs.writeFile(path.join(state, "config.json"), JSON.stringify({ runtimeSource: "managed" }));
  await fs.writeFile(cli, "#!/bin/sh\nexit 0\n");
  await fs.chmod(cli, 0o755);
  const previous = {
    AGY_ACP_BIN: process.env.AGY_ACP_BIN,
    HOME: process.env.HOME,
    homedir: os.homedir,
    keychainPresent: keychain.present,
    GEMINI_HOME: process.env.GEMINI_HOME,
    GEMINI_API_KEY: process.env.GEMINI_API_KEY,
    secretPresent: secretService.present,
    secretRemove: secretService.remove,
  };
  process.env.HOME = home;
  os.homedir = () => home;
  if (managedKeychain) delete process.env.AGY_ACP_BIN; else process.env.AGY_ACP_BIN = cli;
  process.env.GEMINI_HOME = geminiHome;
  if (managedKeychain) delete process.env.GEMINI_API_KEY; else process.env.GEMINI_API_KEY = "offline-fixture";
  keychain.present = async () => managedKeychain;
  secretService.present = async () => false;
  secretService.remove = async () => undefined;
  const captured: CapturedConnection[] = [];
  const hooks = new Map<string, (event: unknown, ctx: OmpCommandContext) => unknown>();
  let provider: { usage?: QuotaUsageProvider } | undefined;
  try {
    await registerOmpAdapter({
      on: (name, handler) => { hooks.set(name, handler); },
      registerTool() {},
      registerCommand() {},
      registerProvider: (_name, value) => { provider = value as typeof provider; },
    }, state, (options: ConstructorParameters<typeof TierConnection>[0]) => quotaConnection(captured, options));

    const usage = provider?.usage;
    if (!usage) throw new Error("provider usage was not registered");
    const report = await usage.fetchUsage({});
    assert.ok(report && report.limits.length > 0, "the fixture quota reply must parse into a report");

    const plan = await inspectRuntimeLaunchPlan(state, { env: process.env });
    const expected = resolveLaunchTarget(plan);
    assert.equal(captured.length, 1, "exactly one quota ACP connection");
    assert.deepEqual(captured[0]?.launch, expected);
    assert.equal(captured[0]?.command, undefined, "quota must not use the fixture-only direct command");
    assert.equal(captured[0]?.args, undefined);
    assert.equal(expected.command, cli);
  } finally {
    if (previous.HOME === undefined) delete process.env.HOME; else process.env.HOME = previous.HOME;
    os.homedir = previous.homedir;
    keychain.present = previous.keychainPresent;
    if (previous.AGY_ACP_BIN === undefined) delete process.env.AGY_ACP_BIN; else process.env.AGY_ACP_BIN = previous.AGY_ACP_BIN;
    if (previous.GEMINI_HOME === undefined) delete process.env.GEMINI_HOME; else process.env.GEMINI_HOME = previous.GEMINI_HOME;
    if (previous.GEMINI_API_KEY === undefined) delete process.env.GEMINI_API_KEY; else process.env.GEMINI_API_KEY = previous.GEMINI_API_KEY;
    secretService.present = previous.secretPresent;
    secretService.remove = previous.secretRemove;
    await hooks.get("session_shutdown")?.({}, {} as OmpCommandContext);
    await fs.rm(root, { recursive: true, force: true });
  }
});
}

// A CLI-only login lives in agy's default profile, while the quota probe runs
// agy against the isolated antigravity-acp profile. The fixture agy reports
// quota only when that profile holds a token, as the real CLI does; without
// one it would start its interactive sign-in.
interface CliQuotaFixture { root: string; state: string; bin: string; geminiHome: string }

const cliQuotaToken = JSON.stringify({ token: { refresh_token: "synthetic-cli-refresh-token" } });

async function cliQuotaFixture(options: { loggedOut: boolean }): Promise<CliQuotaFixture> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "omp-cli-quota-sync-"));
  const state = path.join(root, "state");
  const bin = path.join(root, "bin");
  const geminiHome = path.join(root, "gemini");
  await fs.mkdir(state, { recursive: true });
  await fs.mkdir(bin, { recursive: true });
  await fs.mkdir(path.join(geminiHome, "antigravity-cli"), { recursive: true });
  await fs.writeFile(path.join(geminiHome, "antigravity-cli", "antigravity-oauth-token"), cliQuotaToken);
  if (options.loggedOut) {
    await fs.mkdir(path.join(geminiHome, "antigravity-acp"), { recursive: true });
    await fs.writeFile(path.join(geminiHome, "antigravity-acp", "logged-out"), "{}\n");
  }
  await fs.writeFile(path.join(bin, "agy"), [
    "#!/bin/sh",
    'if [ "$1" = acp ] && [ "$2" = --version ]; then echo "agy acp 1.6.0"; exit 0; fi',
    'if [ -f "$GEMINI_HOME/antigravity-acp/antigravity-oauth-token" ]; then',
    "  printf 'Gemini Models\\tWeekly Limit Remaining\\t40%%\\n'; exit 0",
    "fi",
    'echo "Authentication required." >&2; exit 1',
    "",
  ].join("\n"));
  await fs.chmod(path.join(bin, "agy"), 0o755);
  return { root, state, bin, geminiHome };
}

async function cliQuotaReport(fixture: CliQuotaFixture) {
  const previous = {
    PATH: process.env.PATH,
    AGY_ACP_BIN: process.env.AGY_ACP_BIN,
    GEMINI_HOME: process.env.GEMINI_HOME,
    secretPresent: secretService.present,
  };
  process.env.PATH = `${fixture.bin}${path.delimiter}${process.env.PATH ?? ""}`;
  delete process.env.AGY_ACP_BIN;
  process.env.GEMINI_HOME = fixture.geminiHome;
  secretService.present = async () => false;
  const hooks = new Map<string, (event: unknown, ctx: OmpCommandContext) => unknown>();
  let provider: { usage?: QuotaUsageProvider } | undefined;
  try {
    await registerOmpAdapter({
      on: (name, handler) => { hooks.set(name, handler); },
      registerTool() {},
      registerCommand() {},
      registerProvider: (_name, value) => { provider = value as typeof provider; },
    }, fixture.state);
    const usage = provider?.usage;
    if (!usage) throw new Error("provider usage was not registered");
    return await usage.fetchUsage({}, {});
  } finally {
    if (previous.PATH === undefined) delete process.env.PATH; else process.env.PATH = previous.PATH;
    if (previous.AGY_ACP_BIN === undefined) delete process.env.AGY_ACP_BIN; else process.env.AGY_ACP_BIN = previous.AGY_ACP_BIN;
    if (previous.GEMINI_HOME === undefined) delete process.env.GEMINI_HOME; else process.env.GEMINI_HOME = previous.GEMINI_HOME;
    secretService.present = previous.secretPresent;
    await hooks.get("session_shutdown")?.({}, {} as OmpCommandContext);
  }
}

test("CLI quota syncs the CLI login into the isolated profile before probing", { skip: process.platform === "win32" }, async () => {
  const fixture = await cliQuotaFixture({ loggedOut: false });
  try {
    const report = await cliQuotaReport(fixture);
    assert.ok(report && report.limits.length > 0, "a CLI-only login must still produce a quota report");
    assert.equal(
      await fs.readFile(path.join(fixture.geminiHome, "antigravity-acp", "antigravity-oauth-token"), "utf8"),
      cliQuotaToken,
    );
  } finally {
    await fs.rm(fixture.root, { recursive: true, force: true });
  }
});

test("CLI quota does not revive a login after an explicit logout", { skip: process.platform === "win32" }, async () => {
  const fixture = await cliQuotaFixture({ loggedOut: true });
  try {
    assert.equal(await cliQuotaReport(fixture), null, "a logged-out profile reports no quota");
    await assert.rejects(fs.access(path.join(fixture.geminiHome, "antigravity-acp", "antigravity-oauth-token")));
  } finally {
    await fs.rm(fixture.root, { recursive: true, force: true });
  }
});

test("a malformed newer CLI token preserves the valid isolated login", async () => {
  const fixture = await cliQuotaFixture({ loggedOut: false });
  const source = path.join(fixture.geminiHome, "antigravity-cli", "antigravity-oauth-token");
  const target = path.join(fixture.geminiHome, "antigravity-acp", "antigravity-oauth-token");
  const env = { GEMINI_HOME: fixture.geminiHome };
  try {
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, cliQuotaToken);
    for (const malformed of ["not-json", "null", "{}", '{"token":{"refresh_token":" "}}']) {
      await fs.writeFile(source, malformed);
      await fs.utimes(target, new Date(1_000), new Date(1_000));
      await fs.utimes(source, new Date(2_000), new Date(2_000));
      assert.equal(syncAntigravityOAuthToken(env), false);
      assert.equal(await fs.readFile(target, "utf8"), cliQuotaToken);
    }
  } finally {
    await fs.rm(fixture.root, { recursive: true, force: true });
  }
});

test("an oversized CLI token is not copied into the isolated profile", async () => {
  const fixture = await cliQuotaFixture({ loggedOut: false });
  const source = path.join(fixture.geminiHome, "antigravity-cli", "antigravity-oauth-token");
  const target = path.join(fixture.geminiHome, "antigravity-acp", "antigravity-oauth-token");
  const env = { GEMINI_HOME: fixture.geminiHome };
  try {
    await fs.writeFile(source, JSON.stringify({ token: { refresh_token: "x".repeat(2 * 1024 * 1024) } }));
    assert.equal(syncAntigravityOAuthToken(env), false);
    await assert.rejects(fs.access(target), { code: "ENOENT" });
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, cliQuotaToken);
    await fs.utimes(target, new Date(1_000), new Date(1_000));
    await fs.utimes(source, new Date(2_000), new Date(2_000));
    assert.equal(syncAntigravityOAuthToken(env), false);
    assert.equal(await fs.readFile(target, "utf8"), cliQuotaToken);
  } finally {
    await fs.rm(fixture.root, { recursive: true, force: true });
  }
});

test("a valid CLI token replaces a malformed newer isolated token", async () => {
  const fixture = await cliQuotaFixture({ loggedOut: false });
  const source = path.join(fixture.geminiHome, "antigravity-cli", "antigravity-oauth-token");
  const target = path.join(fixture.geminiHome, "antigravity-acp", "antigravity-oauth-token");
  try {
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, "{");
    await fs.utimes(source, new Date(1_000), new Date(1_000));
    await fs.utimes(target, new Date(2_000), new Date(2_000));
    assert.equal(syncAntigravityOAuthToken({ GEMINI_HOME: fixture.geminiHome }), true);
    assert.equal(await fs.readFile(target, "utf8"), cliQuotaToken);
  } finally {
    await fs.rm(fixture.root, { recursive: true, force: true });
  }
});
