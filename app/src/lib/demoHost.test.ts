import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentPermission, AgentTimelineEvent, SessionInfo } from "./portty";
import { DEFAULT_POLICY, permissionToolInput, policyAllows } from "./policy";

// The core, recorded. Anything the demo let through would show up in `coreCalls`.
const coreCalls: Array<{ command: string; args: unknown }> = [];
const coreHandlers = new Map<string, (event: { payload: unknown }) => void>();
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: unknown = null;
  },
  invoke: (command: string, args: unknown) => {
    coreCalls.push({ command, args });
    return Promise.resolve(command === "list_hosts" ? [] : undefined);
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: (event: string, handler: (event: { payload: unknown }) => void) => {
    coreHandlers.set(event, handler);
    return Promise.resolve(() => coreHandlers.delete(event));
  },
}));

const portty = await import("./portty");
const { DEMO_HOST_ID } = await import("./demoHost");

const TERMINAL = 1;
const CHAT = 2;
const SHARED = 3;

let screens: Map<number, string>;
let sessions: SessionInfo[];
let events: Map<number, AgentTimelineEvent[]>;
let cards: AgentPermission[];
let resolved: Array<{ tool_call_id: string; resolution?: string; by?: string }>;
let notes: string[];
let unlisten: Array<() => void>;

const onOutput = (id: number, data: Uint8Array | null) =>
  void screens.set(id, data ? (screens.get(id) ?? "") + new TextDecoder().decode(data) : "");
const said = (id: number) =>
  (events.get(id) ?? [])
    .map(({ event }) => (event.type === "message_chunk" ? event.text : ""))
    .join("");
const kinds = (id: number) => (events.get(id) ?? []).map(({ event }) => event.type);
const settle = () => vi.advanceTimersByTimeAsync(10_000);
const add = (batch: { id: number; events: AgentTimelineEvent[] }) => {
  const bySeq = new Map((events.get(batch.id) ?? []).map((item) => [item.seq, item]));
  for (const item of batch.events) bySeq.set(item.seq, item);
  events.set(batch.id, [...bySeq.values()].sort((a, b) => a.seq - b.seq));
};

beforeEach(async () => {
  vi.useFakeTimers();
  coreCalls.length = 0;
  screens = new Map();
  sessions = [];
  events = new Map();
  cards = [];
  resolved = [];
  notes = [];
  unlisten = [
    await portty.onList((list) => (sessions = list)),
    await portty.onAdded((info) => void sessions.push(info)),
    await portty.onRemoved((id) => (sessions = sessions.filter((item) => item.id !== id))),
    await portty.onAgentSnapshot(add),
    await portty.onAgentEvent(add),
    await portty.onPermission((request) => void cards.push(request)),
    await portty.onPermissionResolved((item) => void resolved.push(item)),
    await portty.onTransferNote((note) => void notes.push(note.message)),
  ];
  await portty.startDemo();
  await portty.reconnect(onOutput, () => undefined, DEMO_HOST_ID);
  await settle();
});
afterEach(() => {
  portty.stopDemo();
  unlisten.forEach((stop) => stop());
  vi.useRealTimers();
});

/** Every command the app can send, so nothing new slips past the switch unseen. */
const everyCommand = async () => {
  const card = cards[0]!;
  await Promise.allSettled([
    portty.listHosts(),
    portty.pair("portty1:not-a-real-code", onOutput, () => undefined),
    portty.renameHost(DEMO_HOST_ID, "x"),
    portty.setHostDefaultDir(DEMO_HOST_ID, "workspace", "my-website"),
    portty.removeHost(DEMO_HOST_ID),
    portty.attach(TERMINAL),
    portty.resumeOutput(TERMINAL),
    portty.pauseStream(),
    portty.resumeStream(),
    portty.input(TERMINAL, "rm -rf ~\r"),
    portty.detach(),
    portty.newSession(),
    portty.newSessionIn("my-website"),
    portty.newSessionInRoot("home", "Projects"),
    portty.listTerminalRoots(),
    portty.listDirsIn("home", ""),
    portty.listWorkspaceDirs(""),
    portty.newAgent("codex"),
    portty.newAgentIn("codex", "my-website"),
    portty.listAgentProviders(),
    portty.listAgentSessions(""),
    portty.listAgentSessionsFor("", "codex"),
    portty.resumeAgentSession("", "demo-home-page"),
    portty.agentPrompt(CHAT, "private words"),
    portty.agentCancel(CHAT),
    portty.agentSetMode(CHAT, "plan"),
    portty.agentSetConfig(CHAT, "model", { select: "sample-fast" }),
    portty.agentAuthenticate(CHAT, "browser"),
    portty.permissionDecision(card, "allow-once"),
    portty.uploadFile("sample-photo.jpg", "sample-photo.jpg"),
    portty.suggestUploadName("file:///private/thing.pdf"),
    portty.probeDownload("notes.md"),
    portty.downloadFile("notes.md", "/tmp/notes.md"),
    portty.rename(TERMINAL, "New name"),
    portty.kill(SHARED),
    portty.registerPush("apns", "token"),
    portty.consumePushWake(),
    portty.decisionLogStore.setItem(`portty:decisions:${DEMO_HOST_ID}`, "[]"),
    portty.decisionLogStore.getItem(`portty:decisions:${DEMO_HOST_ID}`),
    portty.forgetDecisionLog(DEMO_HOST_ID),
    portty.disconnect(),
  ]);
};

describe("the wall between the demo and the core", () => {
  it("lets no command through, whatever the app asks for", async () => {
    // `startDemo` drops any real link itself; that is the only call it makes.
    expect(coreCalls.map((call) => call.command)).toEqual(["disconnect"]);
    coreCalls.length = 0;
    await everyCommand();
    await settle();
    expect(coreCalls).toEqual([]);
  });

  it("does not pass on that the real link was dropped to make room for it", async () => {
    portty.stopDemo();
    let dropped = 0;
    unlisten.push(await portty.onDisconnected(() => void dropped++));
    const starting = portty.startDemo();
    coreHandlers.get("portty://disconnected")!({ payload: null });
    await starting;
    expect(dropped).toBe(0);
  });

  it("still opens our own pages and reads the version number", async () => {
    coreCalls.length = 0;
    await portty.openExternal("https://example.com");
    await portty.appInfo();
    expect(coreCalls.map((call) => call.command)).toEqual(["open_external_url", "app_info"]);
  });

  it("ignores what the core says while the demo is on", async () => {
    const before = sessions;
    coreHandlers.get("portty://list")!({ payload: [] });
    expect(sessions).toBe(before);
  });

  it("refuses what it does not know, and pairing with a real computer", async () => {
    await expect(portty.pair("portty1:x", onOutput, () => undefined)).rejects.toMatchObject({
      kind: "demo",
    });
    await expect(portty.removeHost(DEMO_HOST_ID)).rejects.toMatchObject({ kind: "demo" });
    await expect(portty.downloadFile("a", "b")).rejects.toMatchObject({ kind: "demo" });
  });

  it("goes quiet the moment it is left, and gives the core back", async () => {
    await portty.attach(TERMINAL);
    await portty.input(TERMINAL, "npm test\r");
    portty.stopDemo();
    const seen = screens.get(TERMINAL);
    const listed = sessions;
    await settle();
    expect(screens.get(TERMINAL)).toBe(seen);
    expect(sessions).toBe(listed);
    coreCalls.length = 0;
    await portty.listHosts();
    expect(coreCalls.map((call) => call.command)).toEqual(["list_hosts"]);
  });
});

describe("the sample terminal", () => {
  const type = async (keys: string) => {
    await portty.input(TERMINAL, keys);
    await settle();
    return screens.get(TERMINAL)!;
  };
  beforeEach(async () => {
    await portty.attach(TERMINAL);
    await settle();
  });

  it("answers the commands it lists", async () => {
    expect(await type("ls\r")).toContain("README.md");
    expect(await type("npm test\r")).toContain("4 passed");
  });

  it("only looks answers up: anything else gets the same plain reply", async () => {
    for (const line of ["node -e 1", "constructor", "__proto__", "ls; whoami", "$(whoami)"]) {
      screens.set(TERMINAL, "");
      expect(await type(`${line}\r`)).toContain("The demo doesn't know that command");
    }
  });

  it("edits the line, and drops arrow keys and paste markers", async () => {
    expect(await type("\u001b[200~lx\u001b[201~\u001b[A\u007fs\r")).toContain("package.json");
  });

  it("stops a job with Ctrl C", async () => {
    await portty.input(TERMINAL, "npm test\r");
    await vi.advanceTimersByTimeAsync(400);
    expect(await type("\u0003")).not.toContain("4 passed");
    expect(await type("pwd\r")).toContain("/Users/sam/my-website");
  });

  it("opens and leaves a full-screen program, and shows it again after a return", async () => {
    expect(await type("top\r")).toContain("\u001b[?1049h");
    await portty.detach();
    await portty.attach(TERMINAL);
    await settle();
    expect(screens.get(TERMINAL)).toContain("photo importer");
    expect(await type("q")).toContain("\u001b[?1049l");
  });

  it("keeps its history bounded", async () => {
    for (let i = 0; i < 400; i++) await portty.input(TERMINAL, "help\r");
    await portty.attach(TERMINAL);
    await settle();
    expect(screens.get(TERMINAL)!.length).toBeLessThan(70_000);
  });
});

describe("the sample coding agent", () => {
  const allow = () => portty.permissionDecision(cards.at(-1)!, "allow-once").then(settle);

  it("has an approval waiting as soon as the demo opens", () => {
    expect(sessions.map((item) => item.kind)).toEqual(["shell", "agent", "shell"]);
    expect(cards).toHaveLength(1);
    expect(cards[0]).toMatchObject({ id: CHAT, category: "write" });
  });

  it("goes through both approvals to the end", async () => {
    await portty.attach(CHAT);
    await allow();
    expect(cards.at(-1)!.category).toBe("execute");
    await allow();
    expect(said(CHAT)).toContain("nothing really ran");
    expect(kinds(CHAT).at(-1)).toBe("turn_finished");
    expect(resolved.map((item) => item.resolution)).toEqual(["allowed", "allowed"]);
  });

  it("takes everything but the exact yes as a no", async () => {
    await portty.attach(CHAT);
    await portty.permissionDecision(cards[0]!, "allow-everything");
    await settle();
    expect(resolved.at(-1)).toMatchObject({ resolution: "rejected", by: "phone" });
    expect(said(CHAT)).toContain("I left it as it was");
    expect(cards.filter((card) => card.category === "execute")).toHaveLength(0);
  });

  it("refuses a second answer to the same question", async () => {
    await portty.permissionDecision(cards[0]!, null);
    await expect(portty.permissionDecision(cards[0]!, "allow-once")).rejects.toMatchObject({
      kind: "demo",
    });
  });

  it("asks about each new message, through the app's own approval rules", async () => {
    const id = await portty.newAgent("codex");
    await portty.attach(id);
    await portty.agentPrompt(id, "add a dark theme");
    await expect(portty.agentPrompt(id, "and hurry")).rejects.toMatchObject({ kind: "demo" });
    await settle();
    const allowedByDefault = (card: AgentPermission) =>
      policyAllows(
        DEFAULT_POLICY,
        card.id,
        card.category!,
        card.tool_call.title,
        permissionToolInput(card, events.get(card.id)!),
        card.workspace_scope,
      );
    expect(allowedByDefault(cards.at(-1)!)).toBe(true); // reading a file
    await allow();
    expect(said(id)).toContain("add a dark theme");
    expect(allowedByDefault(cards.at(-1)!)).toBe(false); // running a command
  });

  it("stops when asked, and drops the waiting question", async () => {
    await portty.attach(CHAT);
    await portty.agentCancel(CHAT);
    await settle();
    expect(resolved.at(-1)).toMatchObject({ resolution: "cancelled", by: "system" });
    expect(kinds(CHAT).at(-1)).toBe("turn_finished");
    await portty.attach(CHAT);
    cards = [];
    await settle();
    expect(cards).toHaveLength(0);
  });
});

describe("everything around them", () => {
  it("says that a sample upload went nowhere", async () => {
    await portty.uploadFile("sample-photo.jpg", "sample-photo.jpg");
    await settle();
    expect(notes).toEqual(["(demo: not sent)"]);
  });

  it("stops adding sessions at its limit", async () => {
    for (let i = 0; i < 9; i++) await portty.newSession();
    await expect(portty.newSession()).rejects.toMatchObject({ kind: "demo" });
    await portty.kill(TERMINAL);
    await expect(portty.newSession()).resolves.toBeGreaterThan(0);
  });
});
