// Offline auth command integration test; requires Bun but never launches ACP,
// never touches the real ~/.gemini directory, OMP state or system credential
// stores.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { registerOmpAdapter, keychain, logoutFollow } from "../extension/index.ts";
import { secretService } from "../extension/auth-sync.ts";
import { AntigravityRuntime } from "../extension/runtime.mjs";
import { SessionRuntimePool } from "../extension/runtime-pool.ts";
import type { TierConnection } from "../extension/tier-connection.ts";

const MARKER = "pi-antigravity-acp:managed-by-antigravity";
const fifoCase = process.argv[2] === "--fifo-case" ? process.argv[3] : undefined;
// Keep child artifacts under the parent's root so a killed child cannot leak them.
const stateDir = await fs.mkdtemp(path.join(fifoCase ? process.argv[4] : os.tmpdir(), "omp-auth-command-"));
const geminiHome = await fs.mkdtemp(path.join(fifoCase ? stateDir : os.tmpdir(), "omp-auth-gemini-"));
// Isolate every Antigravity-owned path the handlers touch.
process.env.GEMINI_HOME = geminiHome;
// A local executable makes ensureAntigravityAcpReady resolve offline; the
// loginGoogle prototype stub below keeps it from ever being spawned.
process.env.AGY_ACP_BIN = process.execPath;
const originalApplicable = keychain.applicable;
const originalPresent = keychain.present;
const originalRemove = keychain.remove;
const originalSecretPresent = secretService.present;
const originalSecretRemove = secretService.remove;
const originalSecretApplicable = secretService.applicable;
const originalLoginGoogle = AntigravityRuntime.prototype.loginGoogle;
const originalPoolValues = SessionRuntimePool.prototype.values;
const originalDelayMs = logoutFollow.delayMs;
const originalRetryMs = logoutFollow.retryMs;
const originalRemovalRetryMs = logoutFollow.removalRetryMs;
logoutFollow.delayMs = 10;
logoutFollow.retryMs = 20;
const keychainCalls: string[] = [];
const hooks = new Map<string, Function>();
let command: any;

// Exercise the public provider stream, including first-turn discovery, rather
// than calling an auth helper: a CLI login must reach inference without /login.
async function checkCliLoginGuard() {
  // These fixtures resolve POSIX shell executables and exercise POSIX FIFOs;
  // the remaining command tests below still run on Windows.
  if (process.platform === "win32") return;
  const previousEnv = Object.fromEntries(
    ["HOME", "GEMINI_HOME", "GEMINI_API_KEY", "AGY_ACP_BIN", "PATH"].map(key => [key, process.env[key]]),
  );
  const present = keychain.present;
  const secretPresent = secretService.present;
  const secretApplicable = secretService.applicable;
  const originalHomedir = os.homedir;
  keychain.present = async () => false;
  const cliToken = JSON.stringify({ token: { refresh_token: "offline-cli-refresh" } });
  const cases = [
    { name: "cli-only login", token: cliToken, succeeds: true },
    { name: "CLI login survives unavailable secret service", token: cliToken, secretFailure: true, succeeds: true },
    { name: "missing credentials", succeeds: false },
    { name: "malformed CLI credentials", token: "{", succeeds: false },
    { name: "oversized CLI credentials", token: JSON.stringify({ token: { refresh_token: "x".repeat(2 * 1024 * 1024) } }), succeeds: false },
    { name: "empty CLI refresh token", token: JSON.stringify({ token: { refresh_token: "" } }), succeeds: false },
    { name: "wrong CLI token shape", token: JSON.stringify({ refresh_token: "offline-cli-refresh" }), succeeds: false },
    { name: "corrupt ACP credentials", acpToken: "{", succeeds: false },
    { name: "durable logout", token: cliToken, loggedOut: true, succeeds: false },
    { name: "fresh ACP login supersedes logout marker", managed: true, loggedOut: true,
      acpToken: JSON.stringify({ refresh_token: "offline-fresh-acp-refresh" }), succeeds: true },
    { name: "unknown override rejects CLI login", token: cliToken, explicit: true, succeeds: false },
    { name: "unknown override accepts ACP login", explicit: true,
      acpToken: JSON.stringify({ refresh_token: "offline-acp-refresh" }), succeeds: true },
    { name: "managed runtime rejects CLI login", token: cliToken, managed: true, succeeds: false },
    { name: "managed inference accepts keychain-only login", managed: true, keychainLogin: true, succeeds: true },
    { name: "managed preflight rejects CLI-only keychain", managed: true, cliKeychain: true, succeeds: false },
    { name: "CLI status recognizes synced login without writes", token: cliToken, synced: true, statusOnly: true, succeeds: true },
    { name: "CLI status recognizes personal login without syncing", token: cliToken, statusOnly: true, succeeds: true },
    { name: "CLI status honors logout without syncing", token: cliToken, loggedOut: true, statusOnly: true, succeeds: false },
    { name: "unavailable pinned runtime status retains diagnostics", missingRuntime: true, statusOnly: true, succeeds: false },
    { name: "FIFO CLI credentials", fifo: "cli", succeeds: false },
    { name: "FIFO ACP credentials", fifo: "acp", succeeds: false },
    { name: "FIFO explicit runtime fails closed", fifo: "explicit", explicit: true, succeeds: false },
    { name: "FIFO generated wrapper does not block preflight", fifo: "wrapper", succeeds: false },
  ];
  try {
    for (const fixture of cases) {
      if (fifoCase && fixture.name !== fifoCase) continue;
      if (fixture.fifo && !fifoCase) {
        // AbortSignal cannot interrupt a synchronous FIFO read. The parent
        // enforces the deadline and kills even an event-loop-blocked child.
        try {
          execFileSync(process.execPath, [path.resolve(process.argv[1]), "--fifo-case", fixture.name, stateDir], {
            // Fixture utilities use the original PATH; runtime selection gets
            // its own isolated PATH after the child creates its FIFO.
            env: { ...process.env, PATH: previousEnv.PATH },
            timeout: 10_000,
            killSignal: "SIGKILL",
            stdio: "pipe",
          });
        } catch (cause) {
          throw new Error(`${fixture.name}: subprocess failed or exceeded its 10s deadline`, { cause });
        }
        continue;
      }
      const root = path.join(stateDir, fixture.name.replaceAll(" ", "-"));
      const state = path.join(root, "state");
      const home = path.join(root, "home");
      const gemini = path.join(root, "gemini");
      const bin = path.join(root, "bin");
      const acp = path.join(gemini, "antigravity-acp");
      const sourceToken = path.join(gemini, "antigravity-cli", "antigravity-oauth-token");
      const copiedToken = path.join(acp, "antigravity-oauth-token");
      await fs.mkdir(state, { recursive: true });
      await fs.mkdir(home, { recursive: true });
      await fs.mkdir(bin, { recursive: true });
      await fs.mkdir(acp, { recursive: true });
      const cli = path.join(bin, "agy");
      const explicit = path.join(bin, "custom-acp");
      await fs.writeFile(cli, "#!/bin/sh\nprintf '1.5.3\\n'\n", { mode: 0o755 });
      if (fixture.missingRuntime) await fs.unlink(cli);
      await fs.writeFile(explicit, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      await fs.writeFile(path.join(state, "config.json"), JSON.stringify({ runtimeSource: fixture.managed ? "managed" : "cli" }));
      const managed = path.join(home, ".local", "opt", "agy-acp", "current", "agy_acp_server.par");
      if (fixture.managed) {
        await fs.mkdir(path.dirname(managed), { recursive: true });
        await fs.writeFile(managed, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      }
      if (fixture.token !== undefined) {
        await fs.mkdir(path.dirname(sourceToken), { recursive: true });
        await fs.writeFile(sourceToken, fixture.token);
      }
      if (fixture.fifo) {
        const fifo = fixture.fifo === "cli" ? sourceToken
          : fixture.fifo === "explicit" ? explicit
          : fixture.fifo === "wrapper" ? path.join(state, "agy-acp-cli.sh")
          : path.join(acp, "acp_token.json");
        await fs.mkdir(path.dirname(fifo), { recursive: true });
        if (fixture.fifo === "explicit") await fs.unlink(explicit);
        execFileSync("mkfifo", [fifo]);
        if (fixture.fifo === "explicit") await fs.chmod(explicit, 0o755);
      }
      if (fixture.acpToken !== undefined) await fs.writeFile(path.join(acp, "acp_token.json"), fixture.acpToken);
      if (fixture.synced) await fs.writeFile(copiedToken, cliToken);
      if (fixture.loggedOut) await fs.writeFile(path.join(acp, "logged-out"), "{}");
      if (fixture.loggedOut && fixture.acpToken !== undefined) {
        await fs.utimes(path.join(acp, "logged-out"), new Date(1_000), new Date(1_000));
        await fs.utimes(path.join(acp, "acp_token.json"), new Date(2_000), new Date(2_000));
      }
      process.env.HOME = home;
      // Bun caches homedir at startup, unlike Node. Keep runtime selection in
      // this fixture's isolated home on both hosts.
      os.homedir = () => home;
      process.env.GEMINI_HOME = gemini;
      process.env.PATH = fixture.missingRuntime ? bin : `${bin}${path.delimiter}/usr/bin:/bin`;
      delete process.env.GEMINI_API_KEY;
      if (fixture.explicit) process.env.AGY_ACP_BIN = explicit;
      else delete process.env.AGY_ACP_BIN;
      keychain.present = async (accounts: readonly string[] = ["antigravity-acp", "antigravity"]) =>
        fixture.keychainLogin === true || (fixture.cliKeychain === true && accounts.includes("antigravity"));
      secretService.applicable = fixture.secretFailure ? true : secretApplicable;
      secretService.present = fixture.secretFailure
        ? async () => { throw new Error("offline secret service unavailable"); }
        : secretPresent;
      const localHooks = new Map<string, Function>();
      const launches: Array<{ command: string } | undefined> = [];
      type StreamEvent = { type: string; error?: { errorMessage?: string } };
      type GuardProvider = {
        streamSimple(model: { id: string }, context: unknown,
          options: { apiKey: string; signal: AbortSignal }): AsyncIterable<StreamEvent>;
      };
      let provider: GuardProvider | undefined;
      let prompts = 0;
      let localCommand: { handler: (args: string, context: unknown) => Promise<void> } | undefined;
      const modes = { currentModeId: "default", availableModes: [{ id: "default", name: "Default" }, { id: "yolo", name: "Yolo" }] };
      const models = { currentModelId: "gemini-3.8-flash", availableModels: [{ modelId: "gemini-3.8-flash", name: "Flash" }] };
      await registerOmpAdapter({
        on(name: string, handler: Function) { localHooks.set(name, handler); },
        registerProvider(_name: string, config: unknown) {
          // The adapter's own registration supplies this in-process contract.
          provider = config as GuardProvider;
        },
        registerTool() {},
        registerCommand(_name: string, registered: unknown) {
          localCommand = registered as typeof localCommand;
        },
      }, state, options => {
        launches.push(options.launch);
        const exited = Promise.withResolvers<{ code: number }>();
        const connection = {
          process: { alive: true, pid: process.pid, exited: exited.promise },
          async initialize() { return { protocolVersion: 1, authMethods: [{ id: "key", name: "API key" }], agentCapabilities: {} }; },
          async authenticate() {},
          async newSession() { return { sessionId: "fixture", modes, models }; },
          getSessionState() { return { modes, models }; },
          async setMode() {}, async setModel() {},
          holdPromptWatchdog() { return () => {}; },
          async prompt() { prompts++; return { stopReason: "end_turn" }; },
          async cancel() {}, async closeSession() {}, async discardSession() {},
          async retireForReplacement() {}, async confirmReplacement() {},
          async close() { connection.process.alive = false; exited.resolve({ code: 0 }); },
        };
        // The fixture supplies only the transport operations used by this turn.
        return connection as unknown as TierConnection;
      });
      try {
        assert.ok(provider, "The provider must be registered before its first turn");
        if (fixture.statusOnly) {
          assert.ok(localCommand);
          const notices: string[] = [];
          await localCommand.handler("status", {
            ui: { notify: (message: string) => notices.push(message) },
            sessionManager: { getSessionId: () => "status-fixture" },
          });
          assert.match(notices.join("\n"), fixture.missingRuntime ? /Login:\s+unknown · runtime unavailable/
            : fixture.succeeds ? /Login:\s+ready\b/ : /Login:\s+not ready\b/, fixture.name);
          if (fixture.missingRuntime) {
            assert.match(notices.join("\n"), /Runtime warning:/);
            assert.match(notices.join("\n"), /Active sessions:\s+0/);
          }
          assert.equal(launches.length, 0, "status must not launch ACP");
          await assert.rejects(fs.access(path.join(state, "agy-acp-cli.sh")));
          await assert.rejects(fs.access(path.join(state, "acp-runtime-source.json")));
          if (fixture.synced) assert.equal(await fs.readFile(copiedToken, "utf8"), cliToken);
          else await assert.rejects(fs.access(copiedToken));
          if (fixture.token) assert.equal(await fs.readFile(sourceToken, "utf8"), cliToken);
          continue;
        }
        const readTurn = async (apiKey = MARKER) => {
          const events: StreamEvent[] = [];
          for await (const event of provider!.streamSimple({ id: "gemini-3.8-flash" },
            { messages: [{ role: "user", content: "offline auth regression", timestamp: 1 }], tools: [] },
            { apiKey, signal: AbortSignal.timeout(5000) })) events.push(event);
          return events;
        };
        const events = await readTurn();
        if (fixture.succeeds) {
          assert.equal(events.some(event => event.type === "error"), false, `${fixture.name}: ${JSON.stringify(events)}`);
          assert.ok(events.some(event => event.type === "done"), fixture.name);
          assert.equal(prompts, 1, `${fixture.name}: inference must run`);
          assert.equal(launches.length, 2, `${fixture.name}: discovery and inference must both authenticate`);
          const expected = fixture.managed ? managed : fixture.explicit ? explicit : path.join(state, "agy-acp-cli.sh");
          for (const launch of launches) {
            assert.ok(launch, `${fixture.name}: spawn must carry the selected launch`);
            assert.equal(launch.command, expected, fixture.name);
          }
          if (fixture.token && !fixture.explicit) assert.equal(await fs.readFile(copiedToken, "utf8"), cliToken);
        } else {
          const failure = events.find(event => event.type === "error");
          assert.match(failure?.error?.errorMessage ?? "", /not signed in.*\/login/i, fixture.name);
          assert.equal(launches.length, 0, `${fixture.name}: never start interactive ACP authentication`);
          assert.equal(prompts, 0, fixture.name);
          if (fixture.loggedOut) await assert.rejects(fs.access(copiedToken));
          if (fixture.explicit || fixture.managed) await assert.rejects(fs.access(copiedToken));
        }
      } finally {
        await localHooks.get("session_shutdown")?.({}, {});
      }
    }
  } finally {
    os.homedir = originalHomedir;
    secretService.present = secretPresent;
    secretService.applicable = secretApplicable;
    keychain.present = present;
    for (const [key, value] of Object.entries(previousEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}
try {
  // This fixture exercises a removable macOS keychain on every host; keep the
  // Linux Secret Service probe away from the real user keyring.
  keychain.applicable = true;
  secretService.present = async () => undefined;
  secretService.remove = async () => undefined;
  secretService.applicable = false;
  let keychainEntry = true;
  let flushOnce = false;
  keychain.present = async () => { keychainCalls.push("present"); return keychainEntry; };
  keychain.remove = async () => {
    keychainCalls.push("remove");
    if (!keychainEntry) return false;
    keychainEntry = false;
    if (flushOnce) { flushOnce = false; setTimeout(() => { keychainEntry = true; }, 100); }
    return true;
  };
  await checkCliLoginGuard();
  if (!fifoCase) {
  const registrations: boolean[] = [];
  await registerOmpAdapter({
    on(name: string, handler: Function) { hooks.set(name, handler); },
    registerProvider(_name: string, config: any) { registrations.push(Boolean(config?.apiKey)); }, registerTool() {},
    registerCommand(_name: string, registered: any) { command = registered; },
  }, stateDir);
  // A fresh profile keeps the non-secret config fallback so the catalog lists.
  assert.deepEqual(registrations, [true]);

  const notices: string[] = [];
  const inputs: { message: string; placeholder?: string }[] = [];
  const ompCredentials = new Map<string, any>();
  let refreshCalls = 0;
  const baseContext = {
    ui: { notify: (text: string) => notices.push(text), input: async (message: string, placeholder?: string) => { inputs.push({ message, placeholder }); return "http://127.0.0.1:45678/?state=abc&code=xyz"; } },
    sessionManager: { getSessionId: () => "fixture" },
  };
  const context = { ...baseContext, modelRegistry: {
    authStorage: {
      credentials: (() => {
        const generationListeners: (() => void)[] = [];
        return {
          getOAuth: (provider: string) => ompCredentials.get(provider),
          remove: async (provider: string) => { ompCredentials.delete(provider); for (const listener of generationListeners) listener(); },
          onGeneration: (listener: () => void) => { generationListeners.push(listener); return () => {}; },
          generationListeners,
        };
      })(),
      keys: { describe: () => "local store (oauth marker)" },
    },
    refreshProvider: async () => { refreshCalls++; },
  } };
  ompCredentials.set("antigravity-acp-provider", { type: "oauth", refresh: MARKER, access: MARKER, expires: Number.MAX_SAFE_INTEGER, authorizedAt: 1234567890123, email: "marker@example.com" });
  const sessionRecord = {
    piSessionId: "018f24e1-7cbb-7000-8000-000000000001", acpSessionId: "018f24e1-7cbb-7000-8000-000000000002",
    acpModelId: "gemini-3.8-flash", cwd: stateDir, messageCount: 2, historyFingerprint: "f".repeat(64),
    expectedAssistantFingerprint: "a".repeat(64), lastActive: Date.now(),
  };
  await fs.writeFile(path.join(stateDir, "sessions.json"), JSON.stringify([sessionRecord], null, 2));

  // account: read-only view over OMP marker, isolated ACP state and keychain.
  await command.handler("account", context);
  const account = notices.pop();
  assert.match(account, /Antigravity ACP account/);
  assert.match(account, /Google account:\s+signed in · keychain token; email unavailable/);
  assert.match(account, /ACP authentication:\s+missing/);
  const expectedCredentialStorage = process.platform === "darwin"
    ? "server default (expected: no refreshable token file to reuse)"
    : "server default (secure file)";
  assert.ok(account.split("\n").some(line => line.trim() === `Credential storage: ${expectedCredentialStorage}`), account);
  assert.match(account, /OMP login marker:\s+present · non-secret managed marker · authorized 2009-02-13T23:31:30\.123Z · account marker@example\.com/);
  assert.match(account, /OMP auth source:\s+local store \(oauth marker\)/);
  assert.match(account, /Saved ACP sessions:\s+1/);
  assert.match(account, /Permission:\s+default/);
  assert.match(account, /Active sessions:\s+0/);
  await assert.rejects(command.handler("account extra", context), /Usage:/);

  // A stored id_token file provides the account email without keychain access.
  const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  await fs.mkdir(path.join(geminiHome, "antigravity-acp"), { recursive: true });
  await fs.writeFile(path.join(geminiHome, "antigravity-acp", "acp_token.json"),
    JSON.stringify({ id_token: `${b64url({ alg: "RS256" })}.${b64url({ email: "acp-file@example.com" })}.sig` }));
  await command.handler("account", context);
  assert.match(notices.pop(), /Google account:\s+acp-file@example\.com/);

  // login: upstream OAuth flow stubbed at loginGoogle; the command must map
  // OMP dialogs onto the upstream interaction and return the pasted callback.
  const loginSeen: { pasted?: string } = {};
  AntigravityRuntime.prototype.loginGoogle = async function (_signal: any, onProgress: any, manual: any) {
    onProgress?.("Stub login progress");
    manual.showAuthorizationUrl("https://accounts.google.com/o/oauth2/v2/auth?scope=test", "Open the authorization URL");
    loginSeen.pasted = await manual.promptForCallback();
  } as any;
  // A stale token file must be cleared so the login cannot reuse the old account.
  await fs.mkdir(path.join(geminiHome, "antigravity-acp"), { recursive: true });
  await fs.writeFile(path.join(geminiHome, "antigravity-acp", "acp_token.json"), JSON.stringify({ refresh_token: "stale" }));
  await command.handler("login", context);
  assert.equal(inputs.length, 1);
  assert.equal(inputs[0].message, "Paste the final localhost callback URL (or authorization code):");
  assert.equal(inputs[0].placeholder, "http://127.0.0.1:PORT/?state=…&code=…");
  assert.equal(loginSeen.pasted, "http://127.0.0.1:45678/?state=abc&code=xyz");
  const loginNotice = notices.join("\n");
  assert.ok(loginNotice.includes("Stub login progress"));
  assert.ok(loginNotice.includes("https://accounts.google.com/o/oauth2/v2/auth?scope=test"));
  assert.ok(loginNotice.includes("Antigravity Google login finished — fresh sign-in"), notices.join(" | "));
  assert.ok(loginNotice.includes("fresh sign-in"), notices.join(" | "));
  await assert.rejects(fs.access(path.join(geminiHome, "antigravity-acp", "acp_token.json")));
  await assert.rejects(fs.access(path.join(stateDir, "sessions.json")),
    "Fresh login must not restore ACP mappings owned by the previous Google account");
  assert.equal(JSON.parse(await fs.readFile(path.join(geminiHome, "antigravity-acp", "settings.json"), "utf8").catch(() => "{}")).auth, undefined);
  assert.ok(keychainCalls.includes("remove"), "Login must clear stored credentials for a fresh sign-in");
  // login must refuse while an Antigravity request is active.
  SessionRuntimePool.prototype.values = function () { return [{ isBusy: () => true }]; } as any;
  await assert.rejects(command.handler("login", context), /Wait for active Antigravity requests/);
  SessionRuntimePool.prototype.values = originalPoolValues;
  await assert.rejects(command.handler("login extra", context), /Usage:/);

  // logout with active work must refuse rather than tear down live sessions.
  SessionRuntimePool.prototype.values = function () { return [{ isBusy: () => true }]; } as any;
  await assert.rejects(command.handler("logout", context), /Wait for active Antigravity requests/);
  SessionRuntimePool.prototype.values = originalPoolValues;
  assert.ok(ompCredentials.has("antigravity-acp-provider"), "Refused logout must keep the OMP marker");

  // logout: real upstream runtime.logout() against isolated directories.
  await fs.writeFile(path.join(geminiHome, "antigravity-acp", "acp_token.json"), JSON.stringify({ refresh_token: "secret-ref" }));
  await command.handler("logout", context);
  const logoutNotice = notices.pop();
  assert.match(logoutNotice, /Antigravity ACP: logged out — Google credentials, saved ACP sessions, the macOS keychain entry and the OMP marker record cleared/);
  assert.equal(registrations[registrations.length - 1], false, "Logout must drop the config apiKey fallback");
  assert.equal(refreshCalls, 1, "Logout must refresh the provider after removing the marker");
  await assert.rejects(fs.access(path.join(stateDir, "sessions.json")));
  await assert.rejects(fs.access(path.join(geminiHome, "antigravity-acp", "acp_token.json")));
  assert.equal(JSON.parse(await fs.readFile(path.join(geminiHome, "antigravity-acp", "settings.json"), "utf8").catch(() => "{}")).auth, undefined);
  assert.equal(ompCredentials.size, 0);
  // The keychain stub mirrors the removed ACP item after logout.
  // The next request must build a fresh runtime pool entry, not the closed one.
  await command.handler("account", context);
  const afterLogout = notices.pop();
  assert.match(afterLogout, /Google account:\s+not signed in/);
  assert.match(afterLogout, /ACP authentication:\s+missing/);
  assert.match(afterLogout, /OMP login marker:\s+not stored; run \/login or \/antigravity-acp login/);
  assert.match(afterLogout, /Saved ACP sessions:\s+0/);
  await assert.rejects(command.handler("logout extra", context), /Usage:/);

  // logout without a model registry reports the manual /logout fallback.
  await command.handler("logout", baseContext);
  const fallbackNotice = notices.pop();
  assert.match(fallbackNotice, /logged out — Google credentials, saved ACP sessions and the macOS keychain entry cleared\. The OMP marker record could not be removed; run \/logout to drop it\./);

  const credentialStore = context.modelRegistry.authStorage.credentials;
  const followNotices = () => notices.filter(n => n.includes("finished the logout OMP started"));
  const settle = (ms = 60) => new Promise(resolve => setTimeout(resolve, ms));
  const storeMarker = () => {
    ompCredentials.set("antigravity-acp-provider", { type: "oauth", refresh: MARKER, access: MARKER, expires: Number.MAX_SAFE_INTEGER, authorizedAt: Date.now() });
    for (const listener of credentialStore.generationListeners) listener();
  };

  // The manual command removed the marker itself; the follow-up must stay silent.
  await settle();
  assert.equal(followNotices().length, 0, "Manual logout must not trigger the followed logout");

  // OMP /logout removing the marker finishes the Antigravity-side logout.
  // The keychain stub simulates a dying server flushing its token back once;
  // the durable removal must retry past it.
  await fs.writeFile(path.join(geminiHome, "antigravity-acp", "acp_token.json"), JSON.stringify({ refresh_token: "secret-ref" }));
  await fs.writeFile(path.join(stateDir, "sessions.json"), JSON.stringify([sessionRecord], null, 2));
  keychainEntry = true;
  flushOnce = true;
  storeMarker();
  assert.equal(registrations[registrations.length - 1], true, "A stored marker restores the config apiKey fallback");
  await credentialStore.remove("antigravity-acp-provider");
  assert.equal(registrations[registrations.length - 1], false, "Marker removal must drop the fallback in the same tick");
  await settle(1500);
  const followed = followNotices();
  assert.equal(followed.length, 1, "OMP-side marker removal must trigger the followed logout");
  assert.match(followed[0], /Antigravity ACP: finished the logout OMP started — Google credentials, saved ACP sessions and the macOS keychain entry cleared/);
  assert.equal(keychainEntry, false, "The flushed-back keychain entry must be removed again");
  await assert.rejects(fs.access(path.join(geminiHome, "antigravity-acp", "acp_token.json")));
  await assert.rejects(fs.access(path.join(stateDir, "sessions.json")));

  // Automatic soft-disables (credential_disabled) must not destroy the login.
  storeMarker();
  await fs.writeFile(path.join(geminiHome, "antigravity-acp", "acp_token.json"), JSON.stringify({ refresh_token: "secret-ref" }));
  const removePromise = credentialStore.remove("antigravity-acp-provider");
  hooks.get("credential_disabled")?.({ type: "credential_disabled", provider: "antigravity-acp-provider", disabledCause: "oauth refresh failed" });
  await removePromise;
  await settle();
  assert.equal(followNotices().length, 1, "Automatic credential disables must not trigger the followed logout");

  // A quick re-login after removal cancels the cleanup.
  storeMarker();
  const quickRelogin = credentialStore.remove("antigravity-acp-provider");
  storeMarker();
  await quickRelogin;
  assert.equal(registrations[registrations.length - 1], true, "A quick re-login restores the fallback");
  await settle();
  assert.equal(followNotices().length, 1, "A quick re-login must cancel the followed logout");


  // Command-driven /antigravity-acp login after a logout cancels any pending
  // followed logout and restores the config apiKey fallback.
  storeMarker();
  const pendingRemove = credentialStore.remove("antigravity-acp-provider");
  await pendingRemove;
  assert.equal(registrations[registrations.length - 1], false);
  await command.handler("login", context);
  assert.equal(registrations[registrations.length - 1], true, "Command login must restore the config apiKey fallback");
  await settle();
  assert.equal(followNotices().length, 1, "Command login must cancel any pending followed logout");
  // OMP_ACP_FOLLOW_LOGOUT=0 keeps OMP /logout marker-only.
  process.env.OMP_ACP_FOLLOW_LOGOUT = "0";
  storeMarker();
  await credentialStore.remove("antigravity-acp-provider");
  await settle();
  assert.equal(followNotices().length, 1, "The follow behavior must respect OMP_ACP_FOLLOW_LOGOUT=0");
  delete process.env.OMP_ACP_FOLLOW_LOGOUT;

  // Active requests defer the followed logout until the pool is idle again.
  storeMarker();
  SessionRuntimePool.prototype.values = function () { return [{ isBusy: () => true }]; } as any;
  await credentialStore.remove("antigravity-acp-provider");
  await settle();
  assert.equal(followNotices().length, 1, "A busy pool must defer the followed logout");
  SessionRuntimePool.prototype.values = originalPoolValues;
  await settle(120);
  assert.equal(followNotices().length, 2, "The deferred followed logout must run once the pool is idle");

  // Linux Secret Service: the same command logout clears the system keyring
  // entry together with the macOS keychain and the OMP marker, and the
  // confirmation names it without exposing any token.
  keychainEntry = true;
  let keyringEntry = true, keyringRemovals = 0;
  secretService.applicable = true;
  secretService.present = async () => keyringEntry;
  secretService.remove = async () => { keyringRemovals++; keyringEntry = false; return true; };
  logoutFollow.removalRetryMs = 0;
  storeMarker();
  await command.handler("logout", context);
  const keyringNotice = notices.pop();
  assert.match(keyringNotice,
    /logged out — Google credentials, saved ACP sessions, the macOS keychain entry, the system keyring entry and the OMP marker record cleared/);
  assert.equal(keychainEntry, false);
  assert.equal(keyringEntry, false);
  assert.equal(keyringRemovals, 1, "The keyring entry is cleared exactly once");
  assert.doesNotMatch(keyringNotice, /secret-ref|refresh_token|token=/);
  assert.equal(registrations[registrations.length - 1], false);
  await settle(80);
  assert.equal(followNotices().length, 2, "Clearing the keyring must not schedule a followed logout");

  console.log("Account view, login dialog mapping, logout isolation, busy guard and OMP-logout following: PASS");
  }
} finally {
  keychain.applicable = originalApplicable;
  keychain.present = originalPresent;
  keychain.remove = originalRemove;
  secretService.present = originalSecretPresent;
  secretService.remove = originalSecretRemove;
  secretService.applicable = originalSecretApplicable;
  AntigravityRuntime.prototype.loginGoogle = originalLoginGoogle;
  SessionRuntimePool.prototype.values = originalPoolValues;
  logoutFollow.delayMs = originalDelayMs;
  logoutFollow.retryMs = originalRetryMs;
  logoutFollow.removalRetryMs = originalRemovalRetryMs;
  await hooks.get("session_shutdown")?.({}, {});
  await fs.rm(stateDir, { recursive: true, force: true });
  await fs.rm(geminiHome, { recursive: true, force: true });
}
