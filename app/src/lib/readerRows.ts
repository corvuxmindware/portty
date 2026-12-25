/**
 * Text mode, step one: xterm cells -> rows of styled text.
 *
 * Knows nothing about any program. What the rows MEAN is decided in
 * readerDoc.ts (Claude Code, Codex), readerBars.ts (OpenCode) and readerPanes.ts
 * (any other full-screen program).
 */
import { safeText } from "./safeText";

/** The slice of xterm's buffer API used here, so tests can pass a fake. */
export interface CellLike {
  getChars(): string;
  getWidth(): number;
  isFgDefault(): boolean;
  isFgRGB(): boolean;
  getFgColor(): number;
  isBgDefault(): boolean;
  isBgRGB(): boolean;
  getBgColor(): number;
  isBold(): number;
  isDim(): number;
  isInvisible(): number;
  isInverse?(): number;
}
export interface LineLike {
  readonly isWrapped: boolean;
  readonly length: number;
  getCell(x: number, cell?: CellLike): CellLike | undefined;
}
export interface BufferLike {
  readonly length: number;
  /** "alternate" while a full-screen program owns the screen. */
  readonly type?: "normal" | "alternate";
  /** The cursor is on line `baseY + cursorY`. */
  readonly baseY?: number;
  readonly cursorY?: number;
  readonly cursorX?: number;
  getLine(y: number): LineLike | undefined;
}

/** A stretch of text in one style. */
export interface ReaderRun {
  text: string;
  color?: string;
  background?: string;
  bold?: boolean;
  dim?: boolean;
  /** The cell the cursor is on. Only set while reading a full-screen program
   *  that shows its cursor. */
  cursor?: boolean;
}
export type ReaderLine = ReaderRun[];

/** A stretch of cells painted with one background; `bg` is -1 for the default. */
export interface Band {
  from: number;
  to: number;
  bg: number;
}
export interface Row {
  text: string;
  runs: ReaderLine;
  /** Cells used by the last physical row - what decides if a line was full. */
  width: number;
  /** The row's backgrounds, edge to edge: how programs draw panels. */
  bands: Band[];
  /** Raw colour of the first visible character (-1: the default). */
  lead: number;
}

// ── Cells → rows ───────────────────────────────────────────────────────

/** ANSI 0-15 on Portty's black canvas. */
const ANSI = [
  "#82828c", "#fb7185", "#95c247", "#fbbf24", "#7aa2f7", "#c4a7e7", "#7dcfff", "#d4d4d8",
  "#a1a1aa", "#fda4af", "#b0d472", "#fcd34d", "#9ab8ff", "#d8c2f5", "#a6e3ff", "#f4f4f5",
];

function paletteRgb(index: number): number {
  if (index < 16) return parseInt(ANSI[index]!.slice(1), 16);
  if (index >= 232) return (8 + (index - 232) * 10) * 0x010101;
  const i = index - 16;
  const level = (v: number) => (v === 0 ? 0 : 55 + v * 40);
  return (level(Math.floor(i / 36)) << 16) | (level(Math.floor(i / 6) % 6) << 8) | level(i % 6);
}

function luminance(rgb: number): number {
  const channel = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return (
    0.2126 * channel((rgb >> 16) & 255) +
    0.7152 * channel((rgb >> 8) & 255) +
    0.0722 * channel(rgb & 255)
  );
}
const hex = (rgb: number) => `#${rgb.toString(16).padStart(6, "0")}`;
/** WCAG contrast of a colour on black. */
const contrastOnBlack = (rgb: number) => (luminance(rgb) + 0.05) / 0.05;
/** Below this a colour was picked for a LIGHT laptop theme (or is a faint hint)
 *  and would vanish on the phone's black background. */
const MIN_CONTRAST = 4.5;

/** What a reversed (SGR 7) or dark-on-light highlight becomes on the phone. */
const HIGHLIGHT = "#3f3f46";

/** How to read a row; the default is a whole row of ordinary output. */
export interface RowOptions {
  /** Cells to read, for one pane of a screen: `from` up to, not including, `to`. */
  from?: number;
  to?: number;
  /** The cell the cursor is on, when it should be shown. */
  cursorX?: number;
  /** Cells something lies on top of: read as empty. */
  covered?: { left: number; right: number };
  /** The screen is dark, so dark-on-light cells are a highlight - not simply how
   *  a light laptop theme looks. */
  darkPage?: boolean;
}

function readRow(line: LineLike, scratch: CellLike | undefined, options: RowOptions = {}): Row {
  const { from = 0, to = line.length, cursorX = -1, darkPage = false, covered } = options;
  const runs: ReaderRun[] = [];
  const bands: Band[] = [];
  let width = 0;
  let lead = -1;
  let seen = false;
  let lastStyle = "";
  for (let x = from; x < to; x++) {
    if (covered && x >= covered.left && x < covered.right) {
      const last = runs[runs.length - 1];
      if (last) last.text += " ";
      else runs.push({ text: " " });
      continue;
    }
    const cell = line.getCell(x, scratch);
    if (!cell || cell.getWidth() === 0) continue; // second half of a wide glyph
    // Concealed text (SGR 8) is hidden on the laptop; it must stay hidden here.
    const text = (cell.isInvisible() ? "" : safeText(cell.getChars())) || " ";
    if (text !== " ") width = x - from + cell.getWidth();
    const fg = cell.isFgDefault()
      ? -1
      : cell.isFgRGB()
        ? cell.getFgColor()
        : paletteRgb(cell.getFgColor());
    const bg = cell.isBgDefault()
      ? -1
      : cell.isBgRGB()
        ? cell.getBgColor()
        : paletteRgb(cell.getBgColor());
    if (!seen && text !== " ") {
      seen = true;
      lead = fg;
    }
    const band = bands[bands.length - 1];
    const end = x - from + cell.getWidth();
    if (band && band.bg === bg) band.to = end;
    else bands.push({ from: x - from, to: end, bg });
    const bold = cell.isBold() !== 0;
    const dim = cell.isDim() !== 0;
    const pale = bg >= 0 && contrastOnBlack(bg) >= MIN_CONTRAST;
    const lit =
      (cell.isInverse?.() ?? 0) !== 0 ||
      (darkPage && pale && fg >= 0 && contrastOnBlack(fg) < MIN_CONTRAST);
    const cursor = x === cursorX;
    const style = `${fg}/${bg}/${bold ? 1 : 0}${dim ? 1 : 0}${lit ? 1 : 0}${cursor ? 1 : 0}`;
    const last = runs[runs.length - 1];
    if (last && style === lastStyle) {
      last.text += text;
      continue;
    }
    lastStyle = style;
    const run: ReaderRun = { text };
    if (lit) run.background = HIGHLIGHT;
    else {
      if (fg >= 0) {
        if (contrastOnBlack(fg) >= MIN_CONTRAST) run.color = hex(fg);
        else run.dim = true;
      }
      // A light laptop theme's pale backgrounds would swallow light text.
      if (bg >= 0 && !pale && !isPageGrey(bg)) run.background = hex(bg);
    }
    if (bold) run.bold = true;
    if (dim) run.dim = true;
    if (cursor) run.cursor = true;
    runs.push(run);
  }
  return trimEnd({ text: runs.map((run) => run.text).join(""), runs, width, bands, lead });
}

/** Characters `from`..`to` of a styled line. */
export function slice(runs: ReaderLine, from: number, to = Number.POSITIVE_INFINITY): ReaderLine {
  const out: ReaderLine = [];
  let at = 0;
  for (const run of runs) {
    const start = Math.max(from - at, 0);
    const end = Math.min(to - at, run.text.length);
    if (end > start) out.push({ ...run, text: run.text.slice(start, end) });
    at += run.text.length;
  }
  return out;
}

export function trimEnd(row: Row): Row {
  const cursor = row.runs.findIndex((run) => run.cursor);
  const upTo = cursor < 0 ? 0 : row.runs.slice(0, cursor + 1).reduce((n, run) => n + run.text.length, 0);
  const length = Math.max(row.text.trimEnd().length, upTo);
  return { ...row, text: row.text.slice(0, length), runs: slice(row.runs, 0, length) };
}

/**
 * Read the last `maxRows` grid rows, joining the ones the terminal soft-wrapped.
 * After the window got narrower xterm keeps a row's old cells past its edge;
 * they are not on the screen, so `cols` leaves them out.
 */
export function readRows(
  buffer: BufferLike,
  cols: number,
  maxRows: number,
): { rows: Row[]; hasEarlier: boolean; cursor: number } {
  const rows: Row[] = [];
  const cursorLine = (buffer.baseY ?? 0) + (buffer.cursorY ?? -1);
  let cursor = -1;
  let first = Math.max(0, buffer.length - maxRows);
  // Never start in the middle of a soft-wrapped line.
  while (first > 0 && buffer.getLine(first)?.isWrapped) first--;
  const scratch = buffer.getLine(first)?.getCell(0);
  for (let y = first; y < buffer.length; y++) {
    const line = buffer.getLine(y);
    if (!line) continue;
    const row = readRow(line, scratch, { to: Math.min(line.length, cols) });
    const previous = rows[rows.length - 1];
    if (line.isWrapped && previous) {
      previous.text += row.text;
      previous.runs.push(...row.runs);
      previous.width = row.width;
    } else rows.push(row);
    if (y === cursorLine) cursor = rows.length - 1;
  }
  while (rows.length > 0 && rows[rows.length - 1]!.text === "") rows.pop();
  return { rows, hasEarlier: first > 0, cursor };
}

/** Read a rectangle of the screen, one row per grid row. */
export function readRect(
  buffer: BufferLike,
  rect: { top: number; bottom: number; left: number; right: number },
  options: {
    cursor?: { x: number; y: number };
    darkPage?: boolean;
    covered?: { top: number; bottom: number; left: number; right: number };
  } = {},
): Row[] {
  const { cursor, darkPage, covered } = options;
  const rows: Row[] = [];
  const scratch = buffer.getLine(rect.top)?.getCell(0);
  for (let y = rect.top; y < rect.bottom; y++) {
    const line = buffer.getLine(y);
    if (!line) continue;
    rows.push(
      readRow(line, scratch, {
        from: rect.left,
        to: Math.min(rect.right, line.length),
        cursorX: cursor?.y === y ? cursor.x : -1,
        darkPage,
        covered: covered && y >= covered.top && y < covered.bottom ? covered : undefined,
      }),
    );
  }
  return rows;
}

/** A dark theme's own page and panels. Behind single words on the phone's black
 *  background these would be smudges, not panels. */
function isPageGrey(bg: number): boolean {
  const channels = [(bg >> 16) & 0xff, (bg >> 8) & 0xff, bg & 0xff];
  return Math.max(...channels) <= 0x2e && Math.max(...channels) - Math.min(...channels) <= 8;
}

/** Is this background light - a light theme, or a highlight? */
export const isPale = (bg: number) => bg >= 0 && contrastOnBlack(bg) >= MIN_CONTRAST;

// ── Row shapes ─────────────────────────────────────────────────────────

export const RULE_ONLY = /^\s*[╭╮╰╯┌┐└┘├┤]?[─━═╌┄┈▔▁]{3,}[╭╮╰╯┌┐└┘├┤]?\s*$/u;
export const DASHED = /[╌┄┈]/u;
/** Block-element art (a banner's logo). U+258E is left out: it is a quote bar. */
export const LOGO = /[\u2580-\u258d\u258f-\u259f]/u;
export const LOGO_PREFIX = /^[\s\u2580-\u258d\u258f-\u259f]+/u;
export const PROMPT = /^\s*[❯›>](?:\s|$)/u;
export const BULLET = /^\s*[⏺●•](?:\s|$)/u;
export const ELBOW = /^\s*[⎿└](?:\s|$)/u;
/** Spinner frames and one-line notices, always at the left edge. */
export const NOTE = /^[✻✽✳✢✶✺·*∷※▎⚠✔✓✗✘■▸](?:\s|$)/u;
export const TOOL_CALL = /^\s*[⏺●•]\s?[A-Z][\w.:-]*\(/u;
export const NUMBERED = /^\s*[❯›>]?\s*\d+\.\s/u;

export const indentOf = (text: string) => text.length - text.trimStart().length;
export const isRule = (row: Row | undefined) => !!row && RULE_ONLY.test(row.text);
/** A rule that spans the window: the edge of an input box or a dialog. A short
 *  one is content (a table border, a heading underline). */
export const isEdge = (row: Row | undefined, cols: number) =>
  isRule(row) && !DASHED.test(row!.text) && row!.width >= cols * 0.6;

/** `│ text │` around a single cell is a drawn box: keep the text only. More
 *  than one cell is a table and is kept whole. */
export function unbox(row: Row): Row {
  const inner = row.text.match(/^\s*[│┃] ?([^│┃]*)[│┃]$/u);
  if (!inner) return row;
  const start = row.text.search(/[│┃]/u) + 1;
  return trimEnd({
    ...row,
    text: row.text.slice(start, -1),
    runs: slice(row.runs, start, row.text.length - 1),
  });
}
export const isTableRow = (text: string) =>
  /^\s*[┌├└][─━]*[┬┼┴]/u.test(text) || /^\s*[│┃].*[│┃].*[│┃]\s*$/u.test(text);

/** Share of the window a line must fill before the next one can be its wrapped
 *  continuation. Agents keep a margin, so "full" is a little short of `cols`. */
const FULL_LINE = 0.86;
/** Was `row` pushed onto its own line only because `previous` had no room? */
export function continuesLine(previous: Row, row: Row, cols: number): boolean {
  const firstWord = row.text.trimStart().split(/\s/u, 1)[0]!.length;
  return previous.width + 1 + firstWord > cols * FULL_LINE;
}

const styleKey = (run: ReaderRun) =>
  `${run.color ?? ""}${run.background ?? ""}${run.dim ? "~" : ""}${run.cursor ? "_" : ""}${run.text}`;
export const keyOf = (kind: string, lines: ReaderLine[]) =>
  `${kind}\n${lines
    .map((line) => line.map(styleKey).join("\u0001"))
    .join("\n")}`;

export const lineText = (line: ReaderLine) => line.map((run) => run.text).join("");

/** Remove the characters at `drop` - never the one under the cursor. */
function without(line: ReaderLine, drop: Set<number>): ReaderLine {
  let at = 0;
  return line
    .map((run) => {
      const start = at;
      at += run.text.length;
      if (run.cursor) return run;
      return { ...run, text: [...run.text].length === run.text.length
        ? run.text.split("").filter((_, i) => !drop.has(start + i)).join("")
        : run.text };
    })
    .filter((run) => run.text !== "");
}

/**
 * Columns padded for a wide screen, brought together: a stretch that is empty in
 * EVERY row shrinks to two cells, so the columns still line up. Returns null when
 * the rows have fewer than `minGaps` such stretches - they are not columns.
 */
export function squeezeColumns(lines: ReaderLine[], minGaps: number, blank = /[\s]/u): ReaderLine[] | null {
  const texts = lines.map(lineText);
  const end = Math.max(...texts.map((text) => text.length));
  const start = Math.min(...texts.map((text) => (text.trim() ? indentOf(text) : end)));
  const drop = new Set<number>();
  let gaps = 0;
  for (let x = start; x < end; ) {
    let to = x;
    while (to < end && texts.every((text) => to >= text.length || blank.test(text[to]!))) to++;
    // Text on the far side in more than one row, or it is just the longest line.
    const beyond = texts.filter((text) => text.slice(to).trim() !== "").length;
    if (to - x >= 2 && beyond >= 2) {
      gaps++;
      for (let i = x + 2; i < to; i++) drop.add(i);
    }
    x = Math.max(to, x + 1);
  }
  if (gaps < minGaps) return null;
  return drop.size === 0 ? lines : lines.map((line) => without(line, drop));
}

/** Wide padding inside a line (`name          value`) means nothing on a phone. */
export function squeezeSpaces(line: ReaderLine): ReaderLine {
  const text = lineText(line);
  const drop = new Set<number>();
  for (const gap of text.matchAll(/(?<=\S)\s{4,}/gu)) {
    for (let i = 3; i < gap[0].length; i++) drop.add(gap.index + i);
  }
  return drop.size === 0 ? line : without(line, drop);
}
