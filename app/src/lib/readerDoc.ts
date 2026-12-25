/**
 * Text mode: turn a parsed terminal screen into readable blocks.
 *
 * The phone already decodes the host's bytes with xterm.js. This reads the
 * resulting CELLS - text and colour, at the laptop's real grid - and drops what
 * only makes sense on a wide screen: box borders, rules, padding, and line
 * breaks that exist because the laptop window ended there. Nothing here touches
 * the wire or the host (hard rule 1: the host never parses terminal bytes).
 *
 * Two layouts:
 *  - "agent": a coding agent's screen (Claude Code, Codex, OpenCode) - prompts,
 *    replies, tool calls, a menu when it is asking something, an input box.
 *  - "plain": everything else, in the terminal font. Ordinary output keeps its
 *    rows; a full-screen program is taken apart into its panels (readerPanes.ts).
 *
 * Recognising the agent layout is a best effort over somebody else's UI, which
 * can change in any release. So nothing is ever hidden because it was not
 * understood: an unknown row is shown as plain terminal text, and 1:1 stays one
 * tap away.
 */
import {
  BULLET,
  continuesLine,
  DASHED,
  ELBOW,
  indentOf,
  isEdge,
  isRule,
  isTableRow,
  keyOf,
  lineText,
  LOGO,
  LOGO_PREFIX,
  NOTE,
  NUMBERED,
  PROMPT,
  readRect,
  readRows,
  slice,
  squeezeSpaces,
  TOOL_CALL,
  unbox,
  type BufferLike,
  type ReaderLine,
  type Row,
} from "./readerRows";
import { mainColumn, readGrid, readPanels, type Rect } from "./readerPanes";
import { findToast, readBars, readDialog, type AgentScreen } from "./readerBars";

export type { BufferLike, CellLike, LineLike, ReaderLine, ReaderRun } from "./readerRows";

/**
 * user   - what was typed to the agent
 * say    - the agent's prose
 * tool   - a tool call's title
 * output - a tool's output or a diff (terminal font, wraps)
 * table  - box-drawn table (terminal font, scrolls sideways instead of wrapping)
 * note   - status lines: spinner, timings, banner
 * plain  - anything else, exactly as the terminal had it
 */
export type ReaderBlockKind = "user" | "say" | "tool" | "output" | "table" | "note" | "plain";
export interface ReaderBlock {
  kind: ReaderBlockKind;
  lines: ReaderLine[];
  /** Same key = same content, so the view can keep the DOM it already has. */
  key: string;
}

export interface ReaderOption {
  label: string;
  detail: string;
  /** Highlighted on the laptop right now. */
  selected: boolean;
  /** Arrow presses from the highlighted option: negative is up. */
  steps: number;
}
export interface ReaderMenu {
  /** Everything above the options: what is being asked, and about what. `code`
   *  marks the part the dialog itself sets off - a command, a diff. */
  lines: Array<{ runs: ReaderLine; code: boolean }>;
  options: ReaderOption[];
  hint: string;
  /** Identifies the QUESTION. Moving the highlight does not change it. */
  question: string;
  /** The options stand in a row: left and right move the highlight. */
  sideways?: boolean;
  /** One of several questions: Tab goes on to the next without answering. */
  nextTab?: boolean;
}

export interface ReaderDoc {
  layout: "agent" | "plain";
  blocks: ReaderBlock[];
  menu: ReaderMenu | null;
  /** Unsent text in the agent's input box (typed on either device); null when
   *  no input box is on screen. */
  draft: string | null;
  /** The line under the input box: permission mode, shortcuts. */
  status: string;
  /** Older rows exist above the ones read. */
  hasEarlier: boolean;
  /** What stands beside the conversation: a sidebar, another tmux panel. */
  side: ReaderLine[];
}

// ── Menu ───────────────────────────────────────────────────────────────

/** How far up from the bottom a menu may be. Bounds how much old transcript
 *  could ever be mistaken for one. */
const MENU_SEARCH_ROWS = 60;

/**
 * Find a choice the agent is waiting on: a `❯` row with sibling options, below
 * the dialog's top edge. Returns the row its dialog starts at.
 */
/** Key hints and status lines that may follow a live input box or question. */
const MAX_ROWS_AFTER = 4;

/** What a line ends with when a shell waits there: `me@mac ~ %`. */
const SHELL_PROMPT = /[$%#>❯➜]$/u;

/** The row the cursor is on (-1: not known), and whether it is drawn. */
interface Cursor {
  row: number;
  hidden: boolean;
}

/**
 * Did the program quit and leave its input box or question on screen? The
 * cursor tells: a live one keeps it inside, or hides it and parks it after its
 * last line. A shell prompt or later output below means it is only a picture of
 * a question, and keys sent to it would reach the shell.
 */
function leftBehind(rows: Row[], end: number, cursor: Cursor): boolean {
  if (cursor.row < end) return false; // inside it, or not known
  const text = rows[cursor.row]?.text ?? "";
  if (text !== "" && (!cursor.hidden || SHELL_PROMPT.test(text))) return true;
  return rows.slice(end, cursor.row).filter((row) => row.text !== "").length > MAX_ROWS_AFTER;
}

/** `3. [ ] Tests` - in such a list, a button (`Next`, `Submit`) stands in the
 *  boxes' column, deeper than the numbers but not as deep as a description. */
const TICK_BOX = /^\s*(?:[❯›>]\s*)?\d+\.\s+(?=\[.\])/u;

/** The one background a row is painted with from edge to edge, or null. */
const paintOf = (row: Row | undefined): number | null =>
  row?.bands.length === 1 && row.bands[0]!.bg !== -1 ? row.bands[0]!.bg : null;

/** `$ npm test`, `12 + added line`: what a question is about, not its words. */
const COMMAND_OR_DIFF = /^\s*(?:\$\s|\d+\s+[-+]?\S)/u;

/**
 * Where a question starts when no line is drawn above it (Codex). Its panel has
 * a background of its own; in a terminal that does not tell programs its colours
 * there is none, and it starts after the last thing in the conversation.
 */
function panelStart(rows: Row[], at: number): number {
  const paint = paintOf(rows[at + 1]) ?? paintOf(rows[at - 1]);
  let start = at;
  if (paint !== null) {
    while (start > 0 && paintOf(rows[start - 1]) === paint) start--;
    return start;
  }
  const isTalk = ({ text }: Row) =>
    /^\s*▸\s/u.test(text) ||
    (indentOf(text) <= 1 && !NUMBERED.test(text) && (BULLET.test(text) || NOTE.test(text) || PROMPT.test(text)));
  while (start > 0 && !isTalk(rows[start - 1]!)) start--;
  if (start === 0) return 0;
  while (start < at && rows[start]!.text !== "") start++;
  return start;
}

function findMenu(
  rows: Row[],
  cols: number,
  cursor: Cursor,
): { menu: ReaderMenu; start: number } | null {
  let at = -1;
  for (let i = rows.length - 1; i >= Math.max(0, rows.length - MENU_SEARCH_ROWS); i--) {
    const text = rows[i]!.text;
    // A prompt already in the transcript sits at the left edge without a
    // number; a dialog's highlighted option is indented, numbered, or both.
    if (PROMPT.test(text) && text.trim().length > 1 && (indentOf(text) > 0 || NUMBERED.test(text))) {
      at = i;
      break;
    }
  }
  if (at < 0) return null;

  let start = at;
  while (start > 0 && !isEdge(rows[start - 1], cols)) start--;
  const framed = start > 0;
  if (!framed) start = panelStart(rows, at);
  const pointer = rows[at]!.text.search(/[❯›>]/u);
  let column = pointer + 1 + indentOf(rows[at]!.text.slice(pointer + 1));
  if (!NUMBERED.test(rows[at]!.text)) {
    let above = at - 1;
    while (above > start && rows[above]!.text !== "" && !TICK_BOX.test(rows[above]!.text)) above--;
    // The highlight is on a button: the list's own column is further left.
    if (rows[above]?.text.match(TICK_BOX)?.[0].length === column) column = indentOf(rows[above]!.text);
  }
  let buttons = -1;
  const inList = (row: Row | undefined) =>
    !!row && row.text !== "" && !isRule(row) && indentOf(row.text) >= column;
  let first = at;
  while (first > start && inList(rows[first - 1])) first--;
  // A deeper row with no option above it belongs to the question, not the list.
  while (first < at && indentOf(rows[first]!.text) !== column) first++;

  const options: ReaderOption[] = [];
  let selected = 0;
  let end = first;
  for (let i = first; i < rows.length; i++) {
    const row = rows[i]!;
    if (i !== at && !inList(row)) {
      // A numbered list may continue past a blank row or a divider.
      let next = i;
      while (next < rows.length && (rows[next]!.text === "" || isRule(rows[next]))) next++;
      const more = rows[next];
      if (next > i && more && NUMBERED.test(more.text) && indentOf(more.text) === column) {
        i = next - 1;
        continue;
      }
      break;
    }
    const text = row.text.slice(i === at ? pointer + 1 : 0).trim();
    if (i === at) selected = options.length;
    const indent = indentOf(row.text);
    if (i === at || indent === column || indent === buttons || options.length === 0) {
      buttons = row.text.match(TICK_BOX)?.[0].length ?? buttons;
      // Columns are padding on a wide screen: `Opus      Best for complex work`.
      const [label = "", ...rest] = text.split(/\s{2,}/u);
      options.push({ label, detail: rest.join(" "), selected: i === at, steps: 0 });
    } else {
      const option = options[options.length - 1]!;
      if (option.detail) option.detail += ` ${text}`;
      else if (continuesLine(rows[i - 1]!, row, cols)) option.label += ` ${text}`;
      else option.detail = text;
    }
    end = i + 1;
  }
  if (options.length < 2 || leftBehind(rows, end, cursor)) return null;
  options.forEach((option, index) => (option.steps = index - selected));

  const lines: ReaderMenu["lines"] = [];
  let code = false;
  for (const row of rows.slice(start, first)) {
    if (isRule(row)) {
      // Dashed rules fence off what the question is about.
      if (DASHED.test(row.text)) code = !code;
    } else if (row.text !== "") {
      const set = code || (!framed && COMMAND_OR_DIFF.test(row.text));
      lines.push({ runs: slice(row.runs, set ? Math.min(indentOf(row.text), 1) : indentOf(row.text)), code: set });
    }
  }
  const question = [
    ...lines.map((line) => line.runs.map((run) => run.text).join("")),
    ...options.map((option) => `${option.label}\u0001${option.detail}`),
  ].join("\n");
  const hint = rows
    .slice(end)
    .map((row) => (isRule(row) ? "" : row.text.trim()))
    .filter(Boolean)
    .join(" ");
  return { menu: { lines, options, hint, question }, start };
}

// ── Transcript ─────────────────────────────────────────────────────────

/** What only Codex writes, next to the shapes it shares with Claude Code. */
const CODEX_TOOL =
  /^•\s(?:Ran|Running|Explored|Exploring|Edited|Editing|Added|Deleted|Updated Plan|Called|Calling|Searched|Searching|Viewed)\b/u;
const CODEX_NOTE = /^\s*(?:>_\s|▸\s|Worked for \S)/u;
/** Its tables have no borders, only a heavy line under the column names. */
const CODEX_TABLE = /^\s*━+(?:\s+━+)+\s*$/u;
/** A picture made of braille dots. */
const DOT_ART = /^[\s\u2800-\u28ff]*[\u2800-\u28ff]{2}[\s\u2800-\u28ff]*$/u;

function readTranscript(rows: Row[], cols: number, codex = false): ReaderBlock[] {
  const blocks: Array<{ kind: ReaderBlockKind; lines: ReaderLine[]; banner?: boolean }> = [];
  let current: (typeof blocks)[number] | null = null;
  let previous: Row | null = null;
  /** The band the last message was painted with. */
  let paint: number | null = null;
  let gap = false;
  const open = (kind: ReaderBlockKind, line: ReaderLine, banner = false) => {
    current = { kind, lines: [line], banner };
    blocks.push(current);
  };
  const append = (block: (typeof blocks)[number], line: ReaderLine) => {
    if (gap) block.lines.push([]);
    block.lines.push(line);
  };
  /** Text after a leading marker such as `⏺ `. */
  const afterMarker = (row: Row) => {
    const marker = row.text.match(/^\s*\S\s*/u)?.[0].length ?? 0;
    return slice(row.runs, marker);
  };

  for (const raw of rows) {
    if (raw.text === "") {
      gap = true;
      continue;
    }
    const row = isTableRow(raw.text) ? raw : unbox(raw);
    const { text } = row;
    const indent = indentOf(text);
    const block = current as (typeof blocks)[number] | null;
    if (text === "") {
      // An empty row inside a drawn box.
    } else if (codex && DOT_ART.test(text)) {
      continue;
    } else if (codex && CODEX_TABLE.test(text) && block && !gap) {
      const names = block.lines.pop();
      if (block.lines.length === 0) blocks.pop();
      while (block.lines.length > 0 && block.lines[block.lines.length - 1]!.length === 0) block.lines.pop();
      open("table", names ?? []);
      current!.lines.push(slice(row.runs, Math.min(indent, 2)));
    } else if (codex && block?.kind === "table" && !gap) {
      block.lines.push(slice(row.runs, Math.min(indent, 2)));
    } else if (codex && CODEX_NOTE.test(text)) {
      const line = slice(row.runs, indent);
      open("note", squeezeSpaces(slice(line, lineText(line).match(/^(?:>_|▸)\s/u)?.[0].length ?? 0)));
    } else if (codex && CODEX_TOOL.test(text)) {
      open("tool", afterMarker(row));
    } else if (codex && block?.kind === "tool" && indent >= 4) {
      open("output", slice(row.runs, 4));
    } else if (isTableRow(text)) {
      const line = slice(row.runs, Math.min(indent, 2));
      if (block?.kind === "table" && !gap) block.lines.push(line);
      else open("table", line);
    } else if (isRule(row)) {
      current = null;
    } else if (LOGO.test(text.trimStart()[0] ?? "")) {
      const skip = text.match(LOGO_PREFIX)![0].length;
      const line = slice(row.runs, skip).map((run) => ({ text: run.text }));
      if (line.length > 0) {
        if (block?.banner && !gap) block.lines.push(line);
        else open("note", line, true);
      }
    } else if (PROMPT.test(text) && indent <= 1) {
      paint = paintOf(raw);
      open("user", afterMarker(row));
    } else if (BULLET.test(text) && indent <= 1) {
      open(TOOL_CALL.test(text) ? "tool" : "say", afterMarker(row));
    } else if (ELBOW.test(text)) {
      open("output", afterMarker(row));
    } else if (NOTE.test(text)) {
      if (block?.kind === "note" && !block.banner && !gap) block.lines.push(afterMarker(row));
      else open("note", afterMarker(row));
    } else if (codex && block?.kind === "user" && paint !== null && paintOf(raw) !== paint) {
      // Codex keeps the message on top while its reply scrolls by underneath.
      open("say", slice(row.runs, Math.min(indent, 2)));
    } else if (!block || block.kind === "table" || block.banner || indent === 0) {
      // Prose resuming after a table, or whose first line is above the window.
      if (indent > 0 && !block?.banner) open("say", slice(row.runs, Math.min(indent, 2)));
      // Not the agent's: shell output before or after it, or a shape this does
      // not know. Shown as it is.
      else if (block?.kind === "plain") append(block, row.runs);
      else open("plain", row.runs);
    } else if (block.kind === "plain") {
      append(block, row.runs);
    } else if (block.kind === "output") {
      append(block, slice(row.runs, Math.min(indent, 5)));
    } else if (!gap && previous !== null && continuesLine(previous, row, cols)) {
      block.lines[block.lines.length - 1]!.push({ text: " " }, ...slice(row.runs, indent));
    } else {
      append(block, block.kind === "note" ? squeezeSpaces(slice(row.runs, indent)) : slice(row.runs, Math.min(indent, 2)));
    }
    previous = row;
    gap = false;
  }

  return dropRepaintedStart(
    blocks.map(({ kind, lines, banner }) => ({ kind, lines, banner, key: keyOf(kind, lines) })),
  );
}

/**
 * When a conversation outgrows the window, Claude Code clears the screen and
 * prints it again from its banner, leaving the older copy in scrollback (the
 * laptop's too). Drop that copy - but only when it really is one: everything
 * between two banners must be repeated, in order, after the second. Words are
 * compared, not colours: the reprint colours the spaces between them otherwise.
 */
function dropRepaintedStart(
  blocks: Array<ReaderBlock & { banner?: boolean }>,
): ReaderBlock[] {
  const words = (block: ReaderBlock) =>
    block.lines.map((runs) => runs.map((run) => run.text).join("")).join("\n");
  let kept = blocks;
  for (;;) {
    const first = kept.findIndex((block) => block.banner);
    if (first < 0) break;
    const second = kept.findIndex((block, i) => i > first && block.banner && words(block) === words(kept[first]!));
    if (second < 0) break;
    const copy = kept.slice(first, second);
    const repeated = copy.every((block, i) => {
      const again = kept[second + i];
      if (!again || again.kind !== block.kind) return false;
      // The last block may have been cut off mid-way by the redraw.
      const [before, after] = [words(block), words(again)];
      return before === after || (i === copy.length - 1 && after.startsWith(before));
    });
    if (!repeated) break;
    kept = [...kept.slice(0, first), ...kept.slice(second)];
  }
  return kept.map(({ kind, lines, key }) => ({ kind, lines, key }));
}

// ── Whole screen ───────────────────────────────────────────────────────

/** An input box is a prompt between two window-wide edges, at most this tall. */
const MAX_INPUT_ROWS = 14;

function findInputBox(
  rows: Row[],
  cols: number,
  cursor: Cursor,
): { top: number; bottom: number } | null {
  let bottom = rows.length - 1;
  while (bottom >= 0 && !isEdge(rows[bottom], cols)) bottom--;
  if (bottom < 1) return null;
  let top = bottom - 1;
  while (top >= 0 && bottom - top <= MAX_INPUT_ROWS && !isEdge(rows[top], cols)) top--;
  if (top < 0 || !isEdge(rows[top], cols)) return null;
  if (!PROMPT.test(rows[top + 1]?.text ?? "")) return null;
  // A numbered row is a menu's highlighted option, not an input line.
  if (NUMBERED.test(rows[top + 1]!.text) || leftBehind(rows, bottom + 1, cursor)) return null;
  // A prompt BELOW the box means these are a shell theme's separators - unless
  // the cursor is in the box, and that is its list of commands to complete.
  const typing = cursor.row > top && cursor.row < bottom;
  if (!typing && rows.slice(bottom + 1).some((row) => PROMPT.test(row.text))) return null;
  return { top, bottom };
}

/** Full-screen agents open the list of commands on TOP of the box. It belongs to
 *  whoever is typing there, not to the conversation: returns where it starts. */
function suggestionsStart(rows: Row[], top: number): number {
  let at = top - 1;
  while (at >= 0 && rows[at]!.text !== "" && !isRule(rows[at])) {
    const { text } = rows[at]!;
    if (PROMPT.test(text) && indentOf(text) > 0) {
      const pointer = text.search(/[❯›>]/u);
      const column = pointer + 1 + indentOf(text.slice(pointer + 1));
      while (at > 0 && rows[at - 1]!.text !== "" && indentOf(rows[at - 1]!.text) >= column) at--;
      return at;
    }
    at--;
  }
  return top;
}

/** Key reminders under Codex's box: true at a keyboard, noise on a phone. */
const CODEX_REMINDER = /^(?:← for agents|\? for shortcuts|f\d+ to view)$/u;

/**
 * Codex's input box: a `›` row with the cursor in it, painted as a band, with a
 * line or two about the session below. Without the paint only those lines tell it
 * from a shell whose prompt is the same sign.
 */
function findComposer(rows: Row[], cursor: Cursor): { top: number; bottom: number } | null {
  let top = cursor.row;
  while (top >= 0 && cursor.row - top <= MAX_INPUT_ROWS && !/^›(?:\s|$)/u.test(rows[top]?.text ?? "")) top--;
  if (top < 0 || cursor.row - top > MAX_INPUT_ROWS || NUMBERED.test(rows[top]!.text)) return null;
  const paint = paintOf(rows[top]);
  let bottom = top + 1;
  if (paint !== null) while (paintOf(rows[bottom]) === paint) bottom++;
  else while (bottom <= cursor.row || (rows[bottom]?.text ?? "") !== "") bottom++;
  const below = rows.slice(bottom).filter((row) => row.text !== "").length;
  if (cursor.row >= bottom || below > 3 || (paint === null && below === 0)) return null;
  return { top, bottom };
}

function readComposer(rows: Row[], cols: number, box: { top: number; bottom: number }): AgentScreen {
  const typed = rows.slice(box.top, box.bottom).filter((row) => row.text !== "");
  const lines = typed.map((row) => slice(row.runs, Math.max(indentOf(row.text), 2)));
  // "Ask Codex to do anything" is greyed out until something is typed.
  const placeholder = lines.every((line) => line.every((run) => run.dim || run.text.trim() === ""));
  const draft = placeholder ? "" : lines.map((line) => lineText(line).trim()).join(" ").trim();
  let end = box.top;
  if (/^[/@$]/u.test(draft)) {
    // The list of commands or files to complete, right above the box.
    let last = end;
    while (last > 0 && rows[last - 1]!.text === "") last--;
    let first = last;
    while (first > 0 && rows[first - 1]!.text !== "") first--;
    if (rows.slice(first, last).some((row) => PROMPT.test(row.text))) end = first;
  }
  const status = rows
    .slice(box.bottom)
    .flatMap((row) => row.text.trim().split(/\s{3,}|\s·\s/u))
    .filter((part) => part !== "" && !CODEX_REMINDER.test(part));
  return {
    blocks: readTranscript(rows.slice(0, end), cols, true),
    menu: null,
    draft,
    status: status.join(" · "),
  };
}

/** Read a coding agent's screen; null when it is not one this app knows. */
function readAgent(grid: Row[], cols: number, cursor: Cursor): AgentScreen | null {
  const rows = grid.map((row) => (isTableRow(row.text) ? row : unbox(row)));

  const input = findInputBox(rows, cols, cursor);
  if (input) {
    const status = rows
      .slice(input.bottom + 1)
      // Phones draw its leading icon (`⏸`, `⏵⏵`) as a coloured emoji.
      .map((row) => row.text.trim().replace(/^[⏴-⏺]+\s*/u, "").replace(/\s{3,}/gu, " · "))
      .filter(Boolean);
    const draft = rows
      .slice(input.top + 1, input.bottom)
      .map((row) => row.text.replace(/^\s*[❯›>]\s?/u, "").trim())
      .join(" ")
      .trim();
    const end = draft ? suggestionsStart(rows, input.top) : input.top;
    return {
      blocks: readTranscript(rows.slice(0, end), cols),
      menu: null,
      draft,
      // More rows than this is a pop-up list (slash commands), not a status.
      status: status.length <= 2 ? status.join(" · ") : "",
    };
  }

  const bars = readBars(grid, cols);
  if (bars) return bars;

  const composer = findComposer(rows, cursor);
  if (composer) return readComposer(rows, cols, composer);

  const codex = rows.some((row) => /^›\s/u.test(row.text) || /^\s*>_ OpenAI Codex/u.test(row.text));
  const found = findMenu(rows, cols, cursor);
  if (found) {
    const blocks = readTranscript(rows.slice(0, found.start), cols, codex);
    return { blocks, menu: found.menu, draft: null, status: "" };
  }

  // Mid-redraw, or a panel this does not know. Tool output is the one marker
  // nothing else prints, so keep the agent layout while it is on screen.
  if (
    rows.some((row) => /^\s*⎿/u.test(row.text) || /^⏺\s/u.test(row.text)) ||
    (rows.some((row) => /^›\s/u.test(row.text) && paintOf(row) !== null) &&
      rows.some((row) => /^[•▸]\s/u.test(row.text)))
  ) {
    return { blocks: readTranscript(rows, cols, codex), menu: null, draft: null, status: "" };
  }
  return null;
}

/** Rows per plain block: small enough that new output redraws one block only. */
const PLAIN_BLOCK_ROWS = 40;
/** A drawn line is as wide as the laptop's window; on a phone it would wrap. */
const RULE_SHOWN = 32;
/** Rows kept of what stands beside the conversation. */
const MAX_SIDE_ROWS = 60;

export function readDoc(
  buffer: BufferLike,
  cols: number,
  maxRows: number,
  cursorHidden = false,
): ReaderDoc {
  const agentDoc = (screen: AgentScreen, hasEarlier: boolean, side: ReaderLine[] = []): ReaderDoc => ({
    ...screen,
    layout: "agent",
    hasEarlier,
    side: [...(screen.side ?? []), ...side],
  });

  const full = buffer.type === "alternate" ? readGrid(buffer, cols) : null;
  const at = { x: buffer.cursorX ?? 0, y: buffer.cursorY ?? 0 };
  if (full) {
    const dialog = readDialog(buffer, full);
    if (dialog) return agentDoc(dialog, false);
    // A sidebar or another tmux panel beside the agent, or a message on top of it:
    // read the agent's own part of the screen by itself.
    const split = mainColumn(full, at);
    const toast = findToast(full);
    if (split || toast) {
      const inBuffer = (rect: Rect) => ({ ...rect, top: rect.top + full.base, bottom: rect.bottom + full.base });
      const main = split?.main ?? { top: 0, bottom: full.rows, left: 0, right: cols };
      const rows = readRect(buffer, inBuffer(main), { covered: toast ? inBuffer(toast) : undefined });
      while (rows.length > 0 && rows[rows.length - 1]!.text === "") rows.pop();
      const agent = readAgent(rows, main.right - main.left, { row: at.y, hidden: cursorHidden });
      if (agent) {
        if (toast) {
          const lines = readRect(buffer, inBuffer({ ...toast, left: toast.left + 1, right: toast.right - 1 }))
            .filter((row) => row.text !== "")
            .map((row) => slice(row.runs, indentOf(row.text)));
          agent.blocks.push({ kind: "output", lines, key: keyOf("output", lines) });
        }
        const said = new Set((agent.side ?? []).map(lineText));
        const side = (split?.rest ?? [])
          .flatMap((rect) => readRect(buffer, inBuffer(rect)))
          .map((row) => slice(row.runs, indentOf(row.text)))
          .filter((line) => line.length > 0 && !said.has(lineText(line)));
        return agentDoc(agent, false, side.slice(0, MAX_SIDE_ROWS));
      }
    }
  }

  const { rows, hasEarlier, cursor } = readRows(buffer, cols, maxRows);
  const agent = readAgent(rows, cols, { row: cursor, hidden: cursorHidden });
  if (agent) return agentDoc(agent, hasEarlier);

  const blocks: ReaderBlock[] = [];
  if (full) blocks.push(...readPanels(buffer, full, cursorHidden ? null : at));
  else {
    const lines = rows.map((row) =>
      isTableRow(row.text) ? row.runs : isRule(row) ? slice(row.runs, 0, RULE_SHOWN) : unbox(row).runs,
    );
    for (let i = 0; i < lines.length; i += PLAIN_BLOCK_ROWS) {
      const part = lines.slice(i, i + PLAIN_BLOCK_ROWS);
      blocks.push({ kind: "plain", lines: part, key: keyOf("plain", part) });
    }
  }
  return { layout: "plain", blocks, menu: null, draft: null, status: "", hasEarlier, side: [] };
}

/**
 * Reuse the previous document's block objects where the content is the same, so
 * a list keyed by reference leaves their DOM - and any text selection in it -
 * alone while the rest of the screen streams.
 */
export function reuseBlocks(previous: ReaderDoc | null, next: ReaderDoc): ReaderDoc {
  if (!previous) return next;
  const known = new Map<string, ReaderBlock[]>();
  for (const block of previous.blocks) {
    const same = known.get(block.key);
    if (same) same.push(block);
    else known.set(block.key, [block]);
  }
  return { ...next, blocks: next.blocks.map((block) => known.get(block.key)?.shift() ?? block) };
}

/** The document as text, for "Copy screen". */
export function docText(doc: ReaderDoc): string {
  const parts = doc.blocks.map((block) => block.lines.map(lineText).join("\n"));
  if (doc.menu) {
    parts.push(
      [...doc.menu.lines.map((line) => lineText(line.runs)), ...doc.menu.options.map((option) => option.label)].join("\n"),
    );
  }
  return parts.join(doc.layout === "agent" ? "\n\n" : "\n").trim();
}
