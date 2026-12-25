/**
 * Text mode for OpenCode, whose screen has none of the shapes readerDoc.ts knows.
 *
 * It paints panels instead of drawing boxes, each with a bar down its left side:
 *
 *   ┃  what is wrong with greet            a message: the bar is coloured
 *
 *      The function returns ...            the reply: no bar, indented
 *      + 1 command                         what it did, in grey
 *
 *   ┃  # Tests                             a tool's output: the bar is the page's
 *   ┃  12 passed                           own colour, so it cannot be seen
 *
 *   ┃  half typed                          the input box: closed by `╹▀▀▀`, its
 *   ┃                                      last line says which agent and model
 *   ┃  Build · Some model
 *   ╹▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
 *
 * A question takes the input box's place, without the closing row. It marks the
 * highlighted answer with colour alone, so when the colours do not say which one
 * that is, no buttons are offered.
 */
import {
  continuesLine,
  indentOf,
  isRule,
  isTableRow,
  keyOf,
  lineText,
  readRect,
  slice,
  squeezeColumns,
  type BufferLike,
  type ReaderLine,
  type ReaderRun,
  type Row,
} from "./readerRows";
import { floatingRects, type Grid, type Rect } from "./readerPanes";
import type { ReaderBlock, ReaderBlockKind, ReaderMenu, ReaderOption } from "./readerDoc";

/** What was read, without the parts every reader fills in the same way. */
export interface AgentScreen {
  blocks: ReaderBlock[];
  menu: ReaderMenu | null;
  draft: string | null;
  status: string;
  /** Text of the screen that is not part of the conversation. */
  side?: ReaderLine[];
}

const BAR = /^\s*┃/u;
/** The row that closes the input box. */
const CLOSE = /^\s*╹▀{8,}/u;
/** A list of commands or files, open on top of the input box. */
const LIST_ROW = /^\s*┃.*┃\s*$/u;
/** The keys a question names under its answers. */
const KEYS = /(?:^|\s)(?:enter|return)\s+\S/u;
const KEY_WORD = /^(?:ctrl\+|shift\+|alt\+|⇆|↑|↓|←|→|enter\b|return\b|esc\b|tab\b|space\b)/u;
const NUMBER = /^\d+\.\s/u;
const SPINNER = /^[\u2800-\u28ff]\s/u;
const TABS_ROW = /^\s*(?:[!?●•\u2800-\u28ff]\s)?\s*(\S.*?)\s+\+\s*$/u;
/** `+ 1 command`, `→ Read file`, `▣  Build · model · 3s`. */
const SUMMARY = /^(?:▣\s|Press ctrl\+|[+→←✱⚙~]\s\S.{0,60}$|\S.* · .*\b\d+(?:\.\d+)?m?s\b)/u;

const trimLine = (line: ReaderLine): ReaderLine => {
  const text = lineText(line);
  return slice(line, indentOf(text), text.trimEnd().length);
};

function channels(color: string): [number, number, number] {
  const rgb = parseInt(color.slice(1), 16);
  return [(rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255];
}
const spread = (color: string) => Math.max(...channels(color)) - Math.min(...channels(color));

/** Written in the grey the program uses for what is not content. */
const isMuted = (line: ReaderLine) =>
  line.every(
    (run) =>
      run.text.trim() === "" ||
      run.dim === true ||
      (run.color !== undefined && spread(run.color) <= 24 && Math.max(...channels(run.color)) <= 0xa8),
  );

const inkOf = (run: ReaderRun | undefined) => (run?.dim ? "dim" : (run?.color ?? ""));

/** What is inside the bar, without the bar. */
function inside(row: Row): ReaderLine {
  const start = row.text.indexOf("┃") + 1;
  const end = LIST_ROW.test(row.text) ? row.text.lastIndexOf("┃") : undefined;
  return slice(row.runs, start, end);
}

// ── Questions ──────────────────────────────────────────────────────────

const finishMenu = (menu: Omit<ReaderMenu, "question">): ReaderMenu => ({
  ...menu,
  question: [
    ...menu.lines.map((line) => lineText(line.runs)),
    ...menu.options.map((option) => `${option.label}\u0001${option.detail}`),
  ].join("\n"),
});

/** `Allow once   Always allow   Reject          ⇆ select  enter confirm` */
function buttonsOf(line: ReaderLine): { options: ReaderOption[]; hint: string } | null {
  const text = lineText(line);
  const labels: Array<{ label: string; at: number }> = [];
  let hintAt = text.length;
  let end = 0;
  for (const word of text.matchAll(/\S+(?: \S+)*/gu)) {
    if (KEY_WORD.test(word[0]) || (labels.length > 0 && word.index - end > 6)) {
      hintAt = word.index;
      break;
    }
    labels.push({ label: word[0], at: word.index });
    end = word.index + word[0].length;
  }
  if (labels.length < 2) return null;
  // The highlighted one stands on its own background.
  const paints = labels.map(({ at }) => {
    let start = 0;
    for (const run of line) {
      if (at < start + run.text.length) return run.background ?? "";
      start += run.text.length;
    }
    return "";
  });
  const lit = paints.map((paint) => paints.filter((other) => other === paint).length === 1);
  const selected =
    labels.length === 2 ? paints.findIndex((paint) => paint !== backgroundOf(line)) : lit.indexOf(true);
  if (selected < 0 || (labels.length > 2 && lit.filter(Boolean).length !== 1)) return null;
  return {
    options: labels.map(({ label }, i) => ({
      label,
      detail: "",
      selected: i === selected,
      steps: i - selected,
    })),
    hint: text.slice(hintAt).trim(),
  };
}
/** The background most of a line has. */
function backgroundOf(line: ReaderLine): string {
  const size = new Map<string, number>();
  for (const run of line) size.set(run.background ?? "", (size.get(run.background ?? "") ?? 0) + run.text.length);
  return [...size].reduce((a, b) => (b[1] > a[1] ? b : a), ["", 0])[0];
}

/** Which of these is in another colour than the rest? -1 when that is not clear. */
function oddOneOut(inks: string[]): number {
  const odd = inks.flatMap((ink, i) => (inks.filter((other) => other === ink).length === 1 ? [i] : []));
  if (inks.length > 2) return odd.length === 1 ? odd[0]! : -1;
  if (inks.length < 2 || odd.length !== 2) return -1;
  // Two answers: the highlight is the colourful one, the other is grey.
  const [a, b] = inks.map((ink) => (ink.startsWith("#") ? spread(ink) : 0));
  return Math.abs(a! - b!) < 24 ? -1 : a! > b! ? 0 : 1;
}

/** `1. SQLite` rows, each with its explanation below. */
function answersOf(lines: ReaderLine[]): { options: ReaderOption[]; first: number; end: number } | null {
  const first = lines.findIndex((line) => NUMBER.test(lineText(line).trimStart()));
  if (first < 0) return null;
  const column = indentOf(lineText(lines[first]!));
  const options: ReaderOption[] = [];
  const inks: string[] = [];
  let end = first;
  for (let i = first; i < lines.length; i++) {
    const text = lineText(lines[i]!);
    if (text.trim() === "") break;
    const indent = indentOf(text);
    if (indent === column && NUMBER.test(text.trimStart())) {
      options.push({ label: text.trim(), detail: "", selected: false, steps: 0 });
      inks.push(inkOf(slice(lines[i]!, indent)[0]));
    } else if (indent > column && options.length > 0) {
      const option = options[options.length - 1]!;
      option.detail = `${option.detail} ${text.trim()}`.trim();
    } else break;
    end = i + 1;
  }
  const selected = oddOneOut(inks);
  if (options.length < 2 || selected < 0) return null;
  options.forEach((option, i) => {
    option.selected = i === selected;
    option.steps = i - selected;
  });
  return { options, first, end };
}

/** The question's text. A paragraph with a command or a diff is set off as code. */
function questionLines(lines: ReaderLine[]): ReaderMenu["lines"] {
  const out: ReaderMenu["lines"] = [];
  let part: ReaderLine[] = [];
  const flush = () => {
    const code = part.some((line) => /^\s*(?:\$\s|\d+\s+[-+]?\s)/u.test(lineText(line)));
    for (const line of part) out.push({ runs: code ? slice(line, Math.min(indentOf(lineText(line)), 2)) : trimLine(line), code });
    part = [];
  };
  for (const line of lines) {
    if (lineText(line).trim() === "") flush();
    else part.push(line);
  }
  flush();
  return out;
}

/** The panel at the bottom when it is not the input box. */
function readQuestion(lines: ReaderLine[]): Pick<AgentScreen, "menu" | "draft"> | null {
  const texts = lines.map((line) => lineText(line).trim());
  const keysAt = texts.findLastIndex((text) => KEYS.test(text));
  if (keysAt < 0) return null;
  for (let i = keysAt; i >= Math.max(0, keysAt - 2); i--) {
    const buttons = buttonsOf(lines[i]!);
    if (!buttons) continue;
    const menu = finishMenu({
      lines: questionLines(lines.slice(0, i)),
      options: buttons.options,
      // In a narrow window the keys go on a line of their own.
      hint: buttons.hint || texts[keysAt]!,
      sideways: true,
    });
    return { menu, draft: null };
  }
  const keys = texts[keysAt]!;
  const nextTab = /⇆\s+tab/u.test(keys);
  const answers = answersOf(lines);
  if (answers && /\b(?:select|toggle)\b/u.test(keys)) {
    const menu = finishMenu({
      lines: questionLines(lines.slice(0, answers.first)),
      options: answers.options,
      hint: keys,
      nextTab,
    });
    return { menu, draft: null };
  }
  if (nextTab && /enter\s+submit/u.test(keys)) {
    // The last page: everything answered, only Enter is left.
    const menu = finishMenu({
      lines: questionLines(lines.slice(0, keysAt)),
      options: [{ label: "Submit answers", detail: "", selected: true, steps: 0 }],
      hint: keys,
      nextTab,
    });
    return { menu, draft: null };
  }
  // An answer being typed: the composer writes into it.
  return { menu: null, draft: "" };
}

// ── The conversation ───────────────────────────────────────────────────

/** Consecutive rows of one panel. */
function panelEnd(rows: Row[], start: number): number {
  const column = rows[start]!.text.indexOf("┃");
  let end = start;
  while (end < rows.length && BAR.test(rows[end]!.text) && rows[end]!.text.indexOf("┃") === column) end++;
  return end;
}

function readConversation(rows: Row[], cols: number): ReaderBlock[] {
  const blocks: Array<{ kind: ReaderBlockKind; lines: ReaderLine[] }> = [];
  const open = (kind: ReaderBlockKind, lines: ReaderLine[]) => {
    if (lines.length > 0) blocks.push({ kind, lines });
  };
  const loose = rows.filter((row) => row.text !== "" && !BAR.test(row.text));
  const margin = Math.min(...loose.map((row) => indentOf(row.text)));
  let previous: Row | null = null;
  let gap = true;
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!;
    if (row.text === "") {
      gap = true;
      continue;
    }
    if (BAR.test(row.text)) {
      const end = panelEnd(rows, i);
      const lines = rows.slice(i, end).map(inside);
      while (lines.length > 0 && lineText(lines[0]!).trim() === "") lines.shift();
      while (lines.length > 0 && lineText(lines[lines.length - 1]!).trim() === "") lines.pop();
      const page = row.bands[0]?.bg ?? -1;
      const isTool = page === -1 ? row.runs.find((run) => run.text.includes("┃"))?.color === undefined : row.lead === page;
      const body = lines.map((line) => slice(line, Math.min(indentOf(lineText(line)), 2)));
      if (isTool && body.length > 0) {
        const title = trimLine(body.shift()!);
        open("tool", [SPINNER.test(lineText(title)) ? slice(title, 2) : title]);
        while (body.length > 0 && lineText(body[0]!).trim() === "") body.shift();
        open("output", body);
      } else open("user", body.map(trimLine));
      previous = null;
      gap = true;
      i = end - 1;
      continue;
    }
    const line = slice(row.runs, margin);
    const text = lineText(line).trimStart();
    const last = blocks[blocks.length - 1];
    if (isTableRow(row.text) || (last?.kind === "table" && !gap && isRule(row))) {
      if (last?.kind === "table" && !gap) last.lines.push(line);
      else open("table", [line]);
    } else if (SUMMARY.test(text) || isMuted(line)) {
      const note = trimLine(line);
      const shown = /^▣\s/u.test(text) ? slice(note, text.length - text.slice(1).trimStart().length) : note;
      if (last?.kind === "note" && !gap) last.lines.push(shown);
      else open("note", [shown]);
    } else if (last?.kind !== "say") {
      open("say", [line]);
    } else if (!gap && previous && continuesLine(previous, row, cols)) {
      last.lines[last.lines.length - 1]!.push({ text: " " }, ...trimLine(line));
    } else {
      if (gap) last.lines.push([]);
      last.lines.push(line);
    }
    previous = row;
    gap = false;
  }
  return blocks.map(({ kind, lines: read }) => {
    const lines = kind === "table" ? (squeezeColumns(read, 1, /[\s─━]/u) ?? read) : read;
    return { kind, lines, key: keyOf(kind, lines) };
  });
}

/** Under the input box: folder, context used, and what stops it while it works. */
function statusOf(meta: string, below: Row[]): string {
  const parts = below.flatMap((row) => row.text.replace(/[■⬝▪·]{3,}/gu, "").trim().split(/\s{2,}/u));
  return [meta, ...parts.filter((part) => part !== "" && !/^(?:ctrl|shift|alt|tab)\b/u.test(part))].join(" · ");
}

/**
 * A message that shows for a few seconds in the top right corner, with a bar on
 * both sides. It covers the conversation, so it is read by itself first.
 */
export function findToast(grid: Grid): Rect | null {
  for (const rect of floatingRects(grid)) {
    const barred = (y: number) =>
      grid.chars[y]?.[rect.left] === "┃" && grid.chars[y]?.[rect.right - 1] === "┃";
    if (rect.left < 8 || !barred(rect.top)) continue;
    // Over a panel of its own colour only the bars tell where it begins.
    let { top, bottom } = rect;
    while (barred(top - 1)) top--;
    while (barred(bottom)) bottom++;
    if (top <= 4) return { ...rect, top, bottom };
  }
  return null;
}

/** Read an OpenCode screen; null when this is not one. */
export function readBars(rows: Row[], cols: number): AgentScreen | null {
  const close = rows.findLastIndex((row) => CLOSE.test(row.text));
  let bottom = close;
  if (close < 0) {
    bottom = rows.length;
    if (bottom === 0 || !BAR.test(rows[bottom - 1]!.text)) return null;
  } else if (rows.slice(close + 1).filter((row) => row.text !== "").length > 3) return null;
  let top = bottom;
  const column = rows[bottom - 1]?.text.indexOf("┃") ?? -1;
  while (top > 0 && BAR.test(rows[top - 1]!.text) && rows[top - 1]!.text.indexOf("┃") === column) top--;
  if (top === bottom) return null;

  let above = top;
  let screen: Pick<AgentScreen, "menu" | "draft"> & { status: string };
  const panel = rows.slice(top, bottom);
  if (close >= 0) {
    // The list of commands sits right on the box and shares its bar.
    let box = 0;
    while (box < panel.length && LIST_ROW.test(panel[box]!.text)) box++;
    const lines = panel.slice(box).map(inside);
    const filled = lines.filter((line) => lineText(line).trim() !== "");
    const meta = filled.pop();
    if (!meta) return null;
    const placeholder = filled.length > 0 && filled.every(isMuted);
    const draft = placeholder ? "" : filled.map((line) => lineText(line).trim()).join(" ");
    screen = { menu: null, draft, status: statusOf(lineText(meta).trim(), rows.slice(close + 1)) };
  } else {
    const question = readQuestion(panel.map(inside));
    if (!question) return null;
    screen = { ...question, status: "" };
    if (question.draft !== null) above = bottom; // show what is being answered
  }

  // The row of open sessions at the very top is not part of this conversation.
  const side: ReaderLine[] = [];
  let start = 0;
  const tabs = rows[0]?.text.match(TABS_ROW);
  if (tabs && rows[0]!.bands.length > 1) {
    side.push([{ text: tabs[1]! }]);
    start = 1;
  }
  const talk = rows.slice(start, above).filter((row) => !/^[\s▀▄█]+$/u.test(row.text) || row.text === "");
  return { ...screen, blocks: readConversation(talk, cols), side };
}

// ── Dialogs ────────────────────────────────────────────────────────────

/** `Switch model                       esc` */
const DIALOG_TITLE = /^\s*(\S.*?)\s{2,}esc\s*$/u;

/** A dialog lying over the screen: a searchable list, or a page of text. */
export function readDialog(buffer: BufferLike, grid: Grid): AgentScreen | null {
  for (const rect of floatingRects(grid)) {
    const rows = readRect(buffer, { ...rect, top: rect.top + grid.base, bottom: rect.bottom + grid.base });
    const titleAt = rows.findIndex((row) => row.text !== "");
    const title = rows[titleAt]?.text.match(DIALOG_TITLE)?.[1];
    if (!title) continue;
    const body = rows.slice(titleAt + 1);
    const menu = listOf(title, body);
    if (menu) return { blocks: [], menu, draft: null, status: "" };
    const lines = body.filter((row) => row.text !== "").map((row) => trimLine(row.runs));
    const text = [[{ text: title, bold: true }], ...lines];
    return {
      blocks: [{ kind: "output", lines: text, key: keyOf("output", text) }],
      menu: null,
      draft: null,
      status: "Esc closes this",
    };
  }
  return null;
}

/** The rows of a list, its highlighted one, and what the keys at its foot do. */
function listOf(title: string, rows: Row[]): ReaderMenu | null {
  const paints = rows.map((row) => row.bands.reduce((a, b) => (b.to - b.from > a.to - a.from ? b : a)).bg);
  const page = paints[0];
  // The keys a list understands may stand on a strip of their own at its foot.
  const foot = paints[paints.length - 1] === page ? null : paints[paints.length - 1];
  const lit = paints.flatMap((bg, i) => (bg !== page && bg !== foot && rows[i]!.text !== "" ? [i] : []));
  if (lit.length !== 1) return null;
  const at = lit[0]!;
  /** `┃ ▪ Name         detail`: the marks stand left of the names' column. */
  const markOf = (text: string) => text.match(/^\s*┃?\s*(?:[▪●✓]\s)?\s*/u)![0].length;
  const column = markOf(rows[at]!.text);
  const options: ReaderOption[] = [];
  let selected = -1;
  let hint = "esc closes";
  /** An empty row since the last name or heading. */
  let gap = false;
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!;
    if (row.text === "") {
      gap = true;
      continue;
    }
    const line = slice(row.runs, markOf(row.text));
    if (markOf(row.text) !== column) continue;
    if (i !== at && isMuted(line) && line.every((run) => run.bold || run.text.trim() === "")) {
      gap = false;
      continue;
    }
    const [label = "", ...rest] = lineText(line).trim().split(/\s{2,}/u);
    // Past an empty row and without a heading: the keys the list understands.
    if (paints[i] === foot || (gap && options.length > 0 && i > at)) {
      hint = [lineText(line).trim().replace(/\s{2,}/gu, " · "), hint].join(" · ");
      continue;
    }
    gap = false;
    if (i === at) selected = options.length;
    options.push({ label, detail: rest.join(" "), selected: i === at, steps: 0 });
  }
  if (selected < 0) return null;
  options.forEach((option, i) => (option.steps = i - selected));
  return finishMenu({ lines: [{ runs: [{ text: title, bold: true }], code: false }], options, hint });
}
