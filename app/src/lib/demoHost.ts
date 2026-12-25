// The built-in demo: a make-believe computer that lives inside the app.
//
// Portty needs a program on the person's own computer, so without one there was
// nothing to see past the setup card - for someone who just installed the app,
// and for an App Review tester. "Try the demo" fills that gap. The screens are
// the real ones; only what stands behind them is replaced (see lib/portty.ts).
//
// What it is NOT: an interpreter, a shell or an agent. Every answer here is text
// written in this file, picked by a plain lookup. Nothing is executed, nothing is
// downloaded, and nothing typed in the demo leaves the phone or is stored on it.
// Anything the demo does not know is refused - it never falls through to the core.

import type {
  AgentConfigOption,
  AgentEvent,
  AgentEventBatch,
  AgentMode,
  AgentPermission,
  AgentProvider,
  AgentTimelineEvent,
  AgentToolKind,
  OutputCb,
  PermissionCategory,
  SavedHost,
  SessionInfo,
  SizeCb,
  TerminalRoot,
} from "./portty";
import {
  SAMPLE_AGENT_COLS,
  SAMPLE_AGENT_DOT,
  SAMPLE_AGENT_ROWS,
  SampleAgentTerminal,
} from "./sampleAgentTerminal";

/** Shaped like a device id so per-host storage keys work; it never reaches the core. */
export const DEMO_HOST_ID = "de".repeat(32);
export const DEMO_COMPUTER_NAME = "Sample computer";
/** What the upload sheet offers instead of opening the phone's file picker. */
export const DEMO_UPLOAD_NAME = "sample-photo.jpg";

const SHELL_COLS = 80;
const SHELL_ROWS = 24;
const MAX_SESSIONS = 12;
const MAX_LINE = 200;
const MAX_TRANSCRIPT = 64 * 1024;
const MAX_EVENTS = 400;
const MAX_QUOTED = 120;
const UPLOAD_BYTES = 248 * 1024;

const lime = (text: string) => `\u001b[38;2;163;230;53m${text}\u001b[0m`;
const grey = (text: string) => `\u001b[38;2;130;130;140m${text}\u001b[0m`;
const lines = (...rows: string[]) => rows.map((row) => `${row}\r\n`).join("");

/** Escape sequences (arrows, paste markers): the sample prompt has no use for them. */
const ESCAPES = /\u001b(?:\[[0-9;?]*[ -/]*[@-~]|O.|.)?/gu;

/** A refusal in plain words, in the shape `friendlyError` shows as it is. */
const refuse = (message: string) => ({ kind: "demo", message, detail: "" });

const FOLDERS: Record<TerminalRoot, Record<string, string[]>> = {
  workspace: {
    "": ["my-website", "notes"],
    "my-website": ["public", "src", "tests"],
    "my-website/src": ["components", "pages"],
  },
  home: {
    "": ["Desktop", "Documents", "Projects"],
    Projects: ["my-website", "notes"],
  },
};

/** The sample commands and their answers. A lookup table, nothing more. */
const ANSWERS: Record<string, string> = {
  help: lines(
    "Sample commands in this demo:",
    "  ls            list the files",
    "  cat notes.md  show a file",
    "  git status    show what changed",
    "  npm test      watch a longer job",
    "  top           a full-screen program (q to leave)",
    "  clear         clear the screen",
    "",
    grey("On your own computer, every command you type runs there."),
  ),
  ls: lines("README.md   notes.md   package.json   public   src   tests"),
  pwd: lines("/Users/sam/my-website"),
  whoami: lines("sam"),
  "cat notes.md": lines(
    "# To do",
    "- [x] New header",
    "- [ ] Fix the contact form",
    "- [ ] Compress the photos",
  ),
  "git status": lines(
    "On branch main",
    "Changes not staged for commit:",
    "  \u001b[31mmodified:   src/pages/contact.html\u001b[0m",
    "",
    "1 file changed",
  ),
};

/** Printed a step at a time, so live output can be seen arriving. */
const TEST_RUN = [
  grey("> my-website@1.0.0 test"),
  "",
  `${lime("✓")} header shows the logo`,
  `${lime("✓")} menu opens on a small screen`,
  `${lime("✓")} contact form checks the address`,
  `${lime("✓")} contact form sends`,
  "",
  lime("Tests: 4 passed, 4 total"),
];

const TOP_SCREEN = [
  "\u001b[?1049h\u001b[2J\u001b[H",
  "\u001b[7m Sample computer          up 3 days          load 1.24 \u001b[0m\r\n",
  "\r\n",
  lines(
    "  PID  NAME                CPU   MEMORY",
    "  412  web server          3.1%   84 MB",
    "  587  database            1.8%  210 MB",
    "  633  photo importer     12.4%  156 MB",
    "  702  backup              0.3%   22 MB",
    "",
  ),
  "  q quit",
].join("");
const LEAVE_FULL_SCREEN = "\u001b[?1049l";

const MODES: AgentMode[] = [
  { id: "default", name: "Default", description: "Asks before it changes anything" },
  { id: "plan", name: "Plan", description: "Makes a plan before changing files" },
];
const CONFIG: AgentConfigOption = {
  id: "model",
  name: "Model",
  description: "Which model answers",
  category: "model",
  current_value: { select: "sample" },
  choices: [
    { value: "sample", name: "Sample model", description: null, group: null },
    { value: "sample-fast", name: "Sample model, fast", description: null, group: null },
  ],
};

interface Shell {
  info: SessionInfo;
  folder: string;
  line: string;
  transcript: string;
  fullScreen: boolean;
  /** Counts jobs, so output scheduled by a stopped one is dropped. */
  job: number;
  busy: boolean;
  /** Set when a coding agent, not a prompt, is on this terminal. */
  agent: SampleAgentTerminal | null;
}

interface Question {
  title: string;
  kind: AgentToolKind;
  category: PermissionCategory;
  detail: Record<string, string>;
  allow: () => void;
  reject: () => void;
}

interface Chat {
  info: SessionInfo;
  events: AgentTimelineEvent[];
  seq: number;
  calls: number;
  /** Counts turns, so steps scheduled by a stopped one are dropped. */
  turn: number;
  busy: boolean;
  config: AgentConfigOption;
  pending: { request: AgentPermission; question: Question } | null;
}

type Args = Record<string, unknown>;

export class DemoHost {
  private stopped = false;
  /** Nothing is announced before the app has connected and set its screens up. */
  private connected = false;
  private readonly timers = new Set<ReturnType<typeof setTimeout>>();
  private readonly shells = new Map<number, Shell>();
  private readonly chats = new Map<number, Chat>();
  private readonly logs = new Map<string, string>();
  private nextId = 1;
  private nextTransfer = 1;
  private viewed: number | null = null;
  private paused = false;
  private onOutput: OutputCb = () => {};
  private onSize: SizeCb = () => {};
  private defaultFolder: { root: TerminalRoot; rel: string } | null = null;

  constructor(private readonly emitEvent: (event: string, payload: unknown) => void) {
    const website = this.addShell("my-website", "my-website");
    website.info.has_activity = true;
    website.transcript =
      lines(grey("Demo: sample answers. Type help to start.")) +
      `${this.prompt(website)}git status\r\n${ANSWERS["git status"]}${this.prompt(website)}`;

    this.addContactFormChat();

    const shared = this.addShell("Agent in a terminal", "my-website");
    shared.info.source = "adopted";
    shared.agent = new SampleAgentTerminal(
      {
        conversation: [
          "Sample coding agent",
          "",
          "❯ make the photos on the home page load faster",
          "",
          `${SAMPLE_AGENT_DOT} The three photos on the home page are 9 MB together. Smaller copies will look the same`,
          "  on a phone and load about ten times faster.",
          "",
          `${SAMPLE_AGENT_DOT} \u001b[1mUpdate\u001b[0m(src/pages/index.html)`,
          "  ⎿  Added 1 line, removed 1 line",
          '       18 \u001b[48;2;74;32;41m-<img src="beach.png">\u001b[0m',
          '       18 \u001b[48;2;34;60;38m+<img src="beach-small.webp" loading="lazy">\u001b[0m',
          "",
        ],
        command: "npm run shrink-photos",
        purpose: "Make smaller copies of the photos",
        options: [
          "1. Yes",
          "2. Yes, and don't ask again for npm run commands in this project",
          "3. No",
        ],
        rejectOption: 2,
        allowed: [
          `${SAMPLE_AGENT_DOT} \u001b[1mBash\u001b[0m(npm run shrink-photos)`,
          "  ⎿  3 photos: 9.1 MB is now 0.8 MB (sample output)",
        ],
        rejected: [`${SAMPLE_AGENT_DOT} Okay, I did not run it.`],
        done: [`${SAMPLE_AGENT_DOT} Done. This is a sample answer from the demo.`, "", "✻ Worked for 6s"],
        footer: "  manual mode on      ? for shortcuts",
      },
      { asking: true },
    );
  }

  /** Stop for good: nothing scheduled may reach the app afterwards. */
  stop(): void {
    this.stopped = true;
    for (const timer of this.timers) clearTimeout(timer);
    this.timers.clear();
  }

  /** The demo's version of a finished `reconnect`. */
  async connect(onOutput: OutputCb, onSize: SizeCb): Promise<void> {
    this.onOutput = onOutput;
    this.onSize = onSize;
    this.later(30, () => {
      this.connected = true;
      this.sendList();
      for (const chat of this.chats.values()) this.replay(chat);
    });
  }

  /** Answer one command the way the core would, or refuse it. */
  async call(command: string, args: Args): Promise<unknown> {
    const id = Number(args.id);
    switch (command) {
      case "list_hosts":
        return [this.savedHost()];
      case "disconnect":
        return false;
      case "consume_push_wake":
        return null;
      case "register_push":
        return undefined;

      case "attach":
      case "resume_output":
        return this.attach(id);
      case "detach":
        this.viewed = null;
        return undefined;
      case "pause_stream":
        this.paused = true;
        return undefined;
      case "resume_stream":
        this.paused = false;
        if (this.viewed !== null) this.show(this.viewed);
        return undefined;
      case "input":
        return this.type(id, String(args.data ?? ""));

      case "new_session":
        return this.newShell("");
      case "new_session_in":
      case "new_session_in_root":
        return this.newShell(String(args.rel ?? ""));
      case "kill":
        return this.end(id);
      case "rename":
        return this.rename(id, String(args.title ?? ""));

      case "list_terminal_roots":
        return ["workspace", "home"] satisfies TerminalRoot[];
      case "list_workspace_dirs":
        return this.folders("workspace", String(args.rel ?? ""));
      case "list_dirs_in":
        return this.folders(args.root === "home" ? "home" : "workspace", String(args.rel ?? ""));
      case "set_host_default_dir": {
        const rel = String(args.rel ?? "").trim();
        this.defaultFolder = rel
          ? { root: args.root === "home" ? "home" : "workspace", rel }
          : null;
        return rel || null;
      }

      case "list_agent_providers":
        return (["claude_code", "open_code", "codex"] satisfies AgentProvider[]).map(
          (provider) => ({ provider, available: true, detail: null }),
        );
      case "list_agent_sessions":
      case "list_agent_sessions_for":
        return {
          rel: String(args.rel ?? ""),
          sessions: [
            {
              acp_session_id: "demo-home-page",
              provider: (args.provider as AgentProvider | undefined) ?? "open_code",
              title: "Tidy up the home page",
              label: "Make the home page easier to read",
              last_active_at_unix_ms: Date.now() - 26 * 60_000,
            },
          ],
        };
      case "new_agent":
      case "new_agent_in":
        return this.newChat(args.provider as AgentProvider, String(args.rel ?? ""));
      case "resume_agent_session":
        return this.resumeChat();
      case "agent_prompt":
        return this.prompted(this.chat(id), String(args.text ?? ""));
      case "agent_cancel":
        return this.cancel(this.chat(id));
      case "agent_set_mode": {
        const mode = MODES.find((item) => item.id === args.modeId);
        if (!mode) throw refuse("The demo doesn't have that mode.");
        this.say(this.chat(id), {
          type: "mode_state",
          current_mode_id: mode.id,
          available_modes: MODES,
        });
        return undefined;
      }
      case "agent_set_config":
        return this.configure(this.chat(id), args.value);
      case "permission_decision":
        return this.decide(this.chat(id), args);

      case "upload_file":
        return this.upload(String(args.remotePath ?? DEMO_UPLOAD_NAME));
      case "probe_download":
      case "download_file":
        throw refuse("The demo has no files to download. Pair your own computer to get files from it.");

      // Kept in memory for as long as the demo runs, and never written down.
      case "decision_log_load":
        return this.logs.get(String(args.host)) ?? null;
      case "decision_log_save":
        this.logs.set(String(args.host), String(args.entries ?? ""));
        return undefined;
      case "decision_log_forget":
        this.logs.delete(String(args.host));
        return undefined;

      default:
        throw refuse("That isn't part of the demo. Leave the demo and pair your computer to use it.");
    }
  }

  // ── Plumbing ───────────────────────────────────────────────────────

  private later(ms: number, run: () => void): void {
    if (this.stopped) return;
    const timer = setTimeout(() => {
      this.timers.delete(timer);
      if (!this.stopped) run();
    }, ms);
    this.timers.add(timer);
  }

  private emit(event: string, payload: unknown): void {
    if (this.connected && !this.stopped) this.emitEvent(event, payload);
  }

  private savedHost(): SavedHost {
    return {
      id: DEMO_HOST_ID,
      name: DEMO_COMPUTER_NAME,
      announced_name: DEMO_COMPUTER_NAME,
      is_renamed: false,
      is_last: true,
      default_dir: this.defaultFolder?.rel ?? null,
      default_root: this.defaultFolder?.root ?? null,
    };
  }

  private folders(root: TerminalRoot, rel: string) {
    return { rel, names: [...(FOLDERS[root][rel] ?? [])] };
  }

  private sessions(): SessionInfo[] {
    return [...this.shells.values(), ...this.chats.values()]
      .map((session) => ({ ...session.info }))
      .sort((a, b) => a.id - b.id);
  }

  private sendList(): void {
    this.emit("portty://list", this.sessions());
  }

  private newInfo(title: string, kind: SessionInfo["kind"]): SessionInfo {
    if (this.shells.size + this.chats.size >= MAX_SESSIONS) {
      throw refuse(`The demo can hold ${MAX_SESSIONS} sessions. End one first, then try again.`);
    }
    return { id: this.nextId++, title, kind, source: "spawned", has_activity: false };
  }

  private info(id: number): SessionInfo {
    const info = (this.shells.get(id) ?? this.chats.get(id))?.info;
    if (!info) throw refuse("That session has ended.");
    return info;
  }

  private end(id: number): void {
    this.info(id);
    const chat = this.chats.get(id);
    if (chat) chat.turn++;
    const shell = this.shells.get(id);
    if (shell) shell.job++;
    this.shells.delete(id);
    this.chats.delete(id);
    if (this.viewed === id) this.viewed = null;
    this.later(10, () => this.emit("portty://removed", id));
  }

  private rename(id: number, title: string): void {
    const info = this.info(id);
    info.title = title.trim().slice(0, 80) || info.title;
    this.later(10, () => this.sendList());
  }

  private attach(id: number): void {
    this.info(id).has_activity = false;
    this.viewed = id;
    this.paused = false;
    this.show(id);
  }

  private show(id: number): void {
    this.later(20, () => {
      if (this.viewed !== id) return;
      const chat = this.chats.get(id);
      if (chat) return this.replay(chat);
      const shell = this.shells.get(id);
      if (!shell) return;
      this.onOutput(id, null);
      if (shell.agent) this.onSize(id, SAMPLE_AGENT_COLS, SAMPLE_AGENT_ROWS);
      else this.onSize(id, SHELL_COLS, SHELL_ROWS);
      const text = shell.agent
        ? shell.agent.screen()
        : shell.transcript + (shell.fullScreen ? TOP_SCREEN : "");
      this.onOutput(id, new TextEncoder().encode(text));
    });
  }

  private noticed(info: SessionInfo): void {
    if (this.viewed === info.id || info.has_activity) return;
    info.has_activity = true;
    this.emit("portty://activity", info.id);
  }

  private upload(path: string): number {
    const id = this.nextTransfer++;
    [0.35, 0.8, 1].forEach((part, i) =>
      this.later(300 * (i + 1), () =>
        this.emit("portty://transfer-progress", {
          id,
          direction: "upload",
          transferred: Math.round(UPLOAD_BYTES * part),
          total: UPLOAD_BYTES,
          path,
        }),
      ),
    );
    this.later(1200, () => {
      this.emit("portty://transfer-complete", { id, direction: "upload", path });
      this.emit("portty://transfer-note", { message: "(demo: not sent)" });
    });
    return id;
  }

  // ── The sample terminal ────────────────────────────────────────────

  private addShell(title: string, folder: string): Shell {
    const shell: Shell = {
      info: this.newInfo(title, "shell"),
      folder,
      line: "",
      transcript: "",
      fullScreen: false,
      job: 0,
      busy: false,
      agent: null,
    };
    this.shells.set(shell.info.id, shell);
    return shell;
  }

  private newShell(rel: string): number {
    const folder = rel.split("/").at(-1) || "~";
    const shell = this.addShell(rel ? `shell · ${rel}` : "shell", folder);
    shell.transcript =
      lines(grey("Demo: sample answers. Type help to start.")) + this.prompt(shell);
    this.later(10, () => this.emit("portty://added", { ...shell.info }));
    return shell.info.id;
  }

  private prompt(shell: Shell): string {
    return `${lime(`➜  ${shell.folder}`)} `;
  }

  private write(shell: Shell, text: string): void {
    let kept = shell.transcript + text;
    if (kept.length > MAX_TRANSCRIPT) {
      kept = kept.slice(-MAX_TRANSCRIPT);
      kept = kept.slice(kept.indexOf("\n") + 1);
    }
    shell.transcript = kept;
    this.stream(shell, text);
  }

  /** Bytes for the screen only: what a full-screen program draws is not history. */
  private stream(shell: Shell, text: string): void {
    if (this.viewed === shell.info.id && !this.paused) {
      this.onOutput(shell.info.id, new TextEncoder().encode(text));
    } else this.noticed(shell.info);
  }

  private type(id: number, keys: string): void {
    const shell = this.shells.get(id);
    if (!shell) throw refuse("That session has ended.");
    if (shell.agent) {
      shell.agent.input(keys);
      this.stream(shell, shell.agent.screen());
      return;
    }
    if (shell.fullScreen) {
      if (!/[q\u0003]/u.test(keys)) return;
      shell.fullScreen = false;
      this.stream(shell, LEAVE_FULL_SCREEN);
      this.write(shell, this.prompt(shell));
      return;
    }
    for (const key of keys.replace(ESCAPES, "").replace(/\r?\n/gu, "\r")) this.key(shell, key);
  }

  private key(shell: Shell, key: string): void {
    if (key === "\u0003") {
      shell.job++;
      shell.busy = false;
      shell.line = "";
      this.write(shell, `^C\r\n${this.prompt(shell)}`);
    } else if (shell.busy || shell.fullScreen) {
      return; // the sample job owns the screen; there is nothing to feed it
    } else if (key === "\r") {
      const line = shell.line.trim().replace(/\s+/gu, " ");
      shell.line = "";
      this.write(shell, "\r\n");
      this.answer(shell, line);
    } else if (key === "\u007f" || key === "\b") {
      if (!shell.line) return;
      shell.line = [...shell.line].slice(0, -1).join("");
      this.write(shell, `\r\u001b[K${this.prompt(shell)}${shell.line}`);
    } else if (key === "\u0015") {
      shell.line = "";
      this.write(shell, `\r\u001b[K${this.prompt(shell)}`);
    } else if (key >= " " && shell.line.length < MAX_LINE) {
      shell.line += key;
      this.write(shell, key);
    }
  }

  private answer(shell: Shell, line: string): void {
    if (line === "clear") {
      shell.transcript = "";
      this.write(shell, `\u001b[H\u001b[2J\u001b[3J${this.prompt(shell)}`);
      return;
    }
    if (line === "top" || line === "htop") {
      shell.fullScreen = true;
      this.stream(shell, TOP_SCREEN);
      return;
    }
    if (line === "npm test") {
      const job = ++shell.job;
      shell.busy = true;
      TEST_RUN.forEach((row, i) =>
        this.later(280 * (i + 1), () => {
          if (shell.job !== job) return;
          this.write(shell, `${row}\r\n`);
          if (i < TEST_RUN.length - 1) return;
          shell.busy = false;
          this.write(shell, this.prompt(shell));
        }),
      );
      return;
    }
    // `Object.hasOwn`: "constructor" typed at the prompt is not an answer.
    const known = Object.hasOwn(ANSWERS, line) ? ANSWERS[line] : null;
    const reply =
      line === ""
        ? ""
        : (known ??
          lines(
            "The demo doesn't know that command. Type help for the ones it does.",
            grey("On your own computer, every command you type runs there."),
          ));
    this.write(shell, reply + this.prompt(shell));
  }

  // ── The sample coding agent ────────────────────────────────────────

  private chat(id: number): Chat {
    const chat = this.chats.get(id);
    if (!chat) throw refuse("That session has ended.");
    return chat;
  }

  private addChat(title: string, provider: AgentProvider): Chat {
    const chat: Chat = {
      info: this.newInfo(title, "agent"),
      events: [],
      seq: 0,
      calls: 0,
      turn: 0,
      busy: false,
      config: CONFIG,
      pending: null,
    };
    this.chats.set(chat.info.id, chat);
    this.say(chat, { type: "session_started", provider });
    this.say(chat, { type: "session_info", title });
    this.say(chat, {
      type: "available_commands",
      commands: [
        { name: "review", description: "Look over the current changes", input_hint: null },
        { name: "test", description: "Run the tests", input_hint: null },
      ],
    });
    this.say(chat, { type: "mode_state", current_mode_id: "default", available_modes: MODES });
    this.say(chat, { type: "config_options", options: [chat.config] });
    this.say(chat, { type: "usage", used_tokens: 8_200, max_tokens: 128_000, cost: null });
    return chat;
  }

  /** Record an event, and show it if this chat is on screen. */
  private say(chat: Chat, event: AgentEvent): void {
    const entry: AgentTimelineEvent = { seq: ++chat.seq, event };
    chat.events.push(entry);
    if (chat.events.length > MAX_EVENTS) {
      // The first events are the session's settings; drop old conversation instead.
      chat.events.splice(6, chat.events.length - MAX_EVENTS);
    }
    if (this.viewed !== chat.info.id) return;
    this.emit("portty://agent-event", {
      id: chat.info.id,
      events: [entry],
    } satisfies AgentEventBatch);
  }

  /** What a computer sends when a chat is opened: its history, then what waits. */
  private replay(chat: Chat): void {
    this.emit("portty://agent-snapshot", {
      id: chat.info.id,
      events: [...chat.events],
    } satisfies AgentEventBatch);
    if (chat.pending) this.emit("portty://permission", chat.pending.request);
  }

  /** Run steps one after another, for as long as this turn is the current one. */
  private steps(chat: Chat, ...steps: Array<[wait: number, run: () => void]>): void {
    const { turn } = chat;
    let at = 0;
    for (const [wait, run] of steps) {
      at += wait;
      this.later(at, () => {
        if (chat.turn === turn) run();
      });
    }
  }

  private finish(chat: Chat, reason = "end_turn"): void {
    chat.busy = false;
    chat.turn++;
    this.say(chat, { type: "turn_finished", stop_reason: reason });
    this.noticed(chat.info);
  }

  private ask(chat: Chat, question: Question): void {
    const toolCallId = `demo-${++chat.calls}`;
    this.say(chat, {
      type: "tool_call",
      tool_call_id: toolCallId,
      title: question.title,
      kind: question.kind,
      status: "pending",
      detail: JSON.stringify(question.detail, null, 2),
    });
    chat.pending = {
      question,
      request: {
        id: chat.info.id,
        tool_call: { tool_call_id: toolCallId, title: question.title },
        options: [
          { option_id: "allow-once", name: "Allow once", kind: "allow_once" },
          { option_id: "reject-once", name: "Reject", kind: "reject_once" },
        ],
        category: question.category,
        connection: 1,
        workspace_scope: "project",
      },
    };
    this.emit("portty://permission", chat.pending.request);
  }

  private decide(chat: Chat, args: Args): void {
    const pending = chat.pending;
    if (!pending || pending.request.tool_call.tool_call_id !== args.toolCallId) {
      throw refuse("That question was already answered.");
    }
    chat.pending = null;
    // Only the exact "allow" counts as yes, as on a real computer.
    const allowed = args.optionId === "allow-once";
    this.steps(chat, [
      10,
      () => {
        this.resolved(pending.request, allowed ? "allowed" : "rejected", "phone");
        this.update(chat, pending.request.tool_call.tool_call_id, allowed ? "in_progress" : "failed");
        if (allowed) pending.question.allow();
        else pending.question.reject();
      },
    ]);
  }

  private resolved(
    request: AgentPermission,
    resolution: "allowed" | "rejected" | "cancelled",
    by: "phone" | "system",
  ): void {
    this.emit("portty://permission-resolved", {
      id: request.id,
      tool_call_id: request.tool_call.tool_call_id,
      resolution,
      by,
    });
  }

  private update(
    chat: Chat,
    toolCallId: string,
    status: "in_progress" | "completed" | "failed",
    output?: string,
  ): void {
    this.say(chat, {
      type: "tool_call_update",
      tool_call_id: toolCallId,
      title: null,
      kind: null,
      status,
      detail: output === undefined ? null : JSON.stringify({ output }),
    });
  }

  private cancel(chat: Chat): void {
    if (!chat.busy) return;
    if (chat.pending) {
      this.update(chat, chat.pending.request.tool_call.tool_call_id, "failed");
      this.resolved(chat.pending.request, "cancelled", "system");
      chat.pending = null;
    }
    this.finish(chat, "cancelled");
  }

  private configure(chat: Chat, value: unknown): void {
    const picked = (value as { select?: unknown } | null)?.select;
    if (!CONFIG.choices.some((choice) => choice.value === picked)) {
      throw refuse("The demo doesn't have that setting.");
    }
    chat.config = { ...chat.config, current_value: { select: String(picked) } };
    this.say(chat, { type: "config_options", options: [chat.config] });
  }

  /** The chat that waits on Home with an approval, so the first tap shows one. */
  private addContactFormChat(): void {
    const chat = this.addChat("Fix the contact form", "open_code");
    chat.busy = true;
    const page = "src/pages/contact.html";
    this.say(chat, {
      type: "user_message",
      text: "The contact form on my website doesn't send. Can you fix it?",
    });
    this.say(chat, { type: "turn_started" });
    this.say(chat, {
      type: "thought_chunk",
      text: "The Send button may not submit the form. I will read the page first.",
    });
    this.say(chat, {
      type: "tool_call",
      tool_call_id: "demo-read",
      title: `Read ${page}`,
      kind: "read",
      status: "completed",
      detail: JSON.stringify({ path: page }),
    });
    this.say(chat, {
      type: "message_chunk",
      text: 'I found it. The Send button is a plain button, so the form never submits. I will make it a submit button.',
    });
    this.ask(chat, {
      title: `Edit ${page}`,
      kind: "edit",
      category: "write",
      detail: {
        path: page,
        change: "Send button: from a plain button to a submit button",
      },
      reject: () => this.leftAlone(chat),
      allow: () => {
        const edit = `demo-${chat.calls}`;
        this.steps(
          chat,
          [500, () => this.update(chat, edit, "completed", "1 line changed (sample output)")],
          [
            500,
            () =>
              this.say(chat, {
                type: "message_chunk",
                text: "The button is fixed. I'd like to run the tests to be sure.",
              }),
          ],
          [700, () => this.askToRunTests(chat)],
        );
      },
    });
  }

  private askToRunTests(chat: Chat): void {
    this.ask(chat, {
      title: "Run npm test",
      kind: "execute",
      category: "execute",
      detail: { command: "npm test", cwd: "/Users/sam/my-website" },
      reject: () => this.leftAlone(chat),
      allow: () => {
        const run = `demo-${chat.calls}`;
        this.steps(
          chat,
          [1400, () => this.update(chat, run, "completed", "Tests: 4 passed, 4 total (sample output)")],
          [
            500,
            () => {
              this.say(chat, {
                type: "message_chunk",
                text: "All 4 tests pass.\n\nThis was the demo, so nothing really ran. On your own computer the agent does the work there, and you answer its questions here.",
              });
              this.finish(chat);
            },
          ],
        );
      },
    });
  }

  private leftAlone(chat: Chat): void {
    this.steps(chat, [
      500,
      () => {
        this.say(chat, {
          type: "message_chunk",
          text: "Okay, I left it as it was. Tell me what you would like instead.",
        });
        this.finish(chat);
      },
    ]);
  }

  private newChat(provider: AgentProvider, rel: string): number {
    const chat = this.addChat(rel ? `Coding agent · ${rel}` : "Coding agent", provider);
    this.later(10, () => this.emit("portty://added", { ...chat.info }));
    return chat.info.id;
  }

  private resumeChat(): number {
    const chat = this.addChat("Tidy up the home page", "open_code");
    this.say(chat, { type: "user_message", text: "Make the home page easier to read." });
    this.say(chat, { type: "turn_started" });
    this.say(chat, {
      type: "message_chunk",
      text: "Done. I shortened the introduction and moved the photos below it.",
    });
    this.say(chat, { type: "turn_finished", stop_reason: "end_turn" });
    this.later(10, () => this.emit("portty://added", { ...chat.info }));
    return chat.info.id;
  }

  /** Any message gets the same sample turn: a file read, an answer, a question. */
  private prompted(chat: Chat, text: string): void {
    if (chat.busy) {
      throw refuse("The sample agent is still busy. Answer its question or stop it first.");
    }
    chat.busy = true;
    const asked = text.trim().replace(/\s+/gu, " ");
    const quoted = asked.length > MAX_QUOTED ? `${asked.slice(0, MAX_QUOTED)}…` : asked;
    this.say(chat, { type: "user_message", text });
    this.say(chat, { type: "turn_started" });
    this.steps(chat, [
      500,
      () =>
        this.ask(chat, {
          title: "Read README.md",
          kind: "read",
          category: "read",
          detail: { path: "README.md" },
          reject: () => this.leftAlone(chat),
          allow: () => {
            const read = `demo-${chat.calls}`;
            this.steps(
              chat,
              [400, () => this.update(chat, read, "completed", "# My website (sample output)")],
              [
                500,
                () =>
                  this.say(chat, {
                    type: "message_chunk",
                    text: "This is the demo, so this is a sample answer. ",
                  }),
              ],
              [
                500,
                () =>
                  this.say(chat, {
                    type: "message_chunk",
                    text: `Your message stays on this phone.\n\nOn your own computer, a real coding agent would now work on “${quoted}” and ask you before each step, like this:`,
                  }),
              ],
              [700, () => this.askToRunTests(chat)],
            );
          },
        }),
    ]);
  }
}
