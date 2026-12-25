/**
 * Text mode for a full-screen program this app knows nothing about: an editor, a
 * pager, a file manager, a monitor, tmux.
 *
 * Such a program is laid out for a wide window - panels side by side, drawn boxes,
 * columns padded to the edge - and that layout is exactly what does not fit a
 * phone. This takes it apart: panels one under the other, borders gone, columns
 * brought together. What the text MEANS is not guessed, so nothing here becomes a
 * button, and every word of the screen is kept.
 */
import {
  indentOf,
  isPale,
  isRule,
  isTableRow,
  keyOf,
  readRect,
  slice,
  squeezeColumns,
  squeezeSpaces,
  type BufferLike,
  type ReaderLine,
  type Row,
} from "./readerRows";
import type { ReaderBlock, ReaderBlockKind } from "./readerDoc";

export interface Rect {
  top: number;
  bottom: number;
  left: number;
  right: number;
}

/** The visible screen as bare characters and backgrounds. */
export interface Grid {
  /** Line of the buffer the screen starts at. */
  base: number;
  rows: number;
  cols: number;
  chars: string[][];
  bgs: number[][];
}

const UPRIGHT = /[│┃║╎┆┊|▏▕]/u;
const CORNER = /[╭╮╰╯┌┐└┘├┤┬┴┼╔╗╚╝╠╣╦╩╬┏┓┗┛┣┫┳┻╋]/u;
const CROSSING = /[┼╋╬]/u;
const LEVEL = /[─━═]/u;
/** Narrower than this it is a gutter or a margin, not a panel. */
const MIN_PANE = 16;
/** Share of the rows a wall must cover. Title and status bars run across it. */
const WALL = 0.85;
/** A wall down only part of the screen must be at least this tall. */
const MIN_WALL_ROWS = 4;
const MAX_DEPTH = 7;

export function readGrid(buffer: BufferLike, cols: number): Grid {
  const base = buffer.baseY ?? 0;
  const chars: string[][] = [];
  const bgs: number[][] = [];
  const scratch = buffer.getLine(base)?.getCell(0);
  for (let y = base; y < buffer.length; y++) {
    const line = buffer.getLine(y);
    const text: string[] = [];
    const paint: number[] = [];
    for (let x = 0; x < cols; x++) {
      const cell = line && x < line.length ? line.getCell(x, scratch) : undefined;
      text.push(cell?.getChars() || " ");
      // Palette and RGB values share a number line; the offset keeps them apart.
      paint.push(
        !cell || cell.isBgDefault() ? -1 : cell.getBgColor() + (cell.isBgRGB() ? 0 : 0x1000000),
      );
    }
    chars.push(text);
    bgs.push(paint);
  }
  return { base, rows: chars.length, cols, chars, bgs };
}

const whole = (grid: Grid): Rect => ({ top: 0, bottom: grid.rows, left: 0, right: grid.cols });

function isBlank(grid: Grid, rect: Rect): boolean {
  for (let y = rect.top; y < rect.bottom; y++) {
    for (let x = rect.left; x < rect.right; x++) if (grid.chars[y]![x]!.trim() !== "") return false;
  }
  return true;
}

/** Is a table's own grid, not the wall between two panels: its rows cross it. */
function isTableWall(grid: Grid, x: number, top: number, bottom: number): boolean {
  let crossings = 0;
  for (let y = top; y < bottom; y++) if (CROSSING.test(grid.chars[y]![x]!)) crossings++;
  return crossings * 12 >= bottom - top;
}

const isDrawnWall = (char: string) => UPRIGHT.test(char) || CORNER.test(char);
/** Share of the rows in which column `x` is drawn. */
function drawnShare(grid: Grid, rect: Rect, x: number): number {
  let drawn = 0;
  for (let y = rect.top; y < rect.bottom; y++) if (isDrawnWall(grid.chars[y]![x]!)) drawn++;
  return drawn / (rect.bottom - rect.top);
}
/** Does something stand between the panel that starts at `left` and the one before it? */
const isWall = (grid: Grid, y: number, left: number) =>
  isDrawnWall(grid.chars[y]![left - 1]!) || grid.bgs[y]![left] !== grid.bgs[y]![left - 1];

/** Panels standing side by side down the whole rectangle. */
function columnsOf(grid: Grid, rect: Rect): Rect[] {
  const height = rect.bottom - rect.top;
  if (height < MIN_WALL_ROWS) return [rect];
  const columns: Rect[] = [];
  let left = rect.left;
  for (let x = left + MIN_PANE; x <= rect.right - MIN_PANE; x++) {
    if (x - left < MIN_PANE) continue;
    const drawn = drawnShare(grid, rect, x) >= WALL;
    if (drawn && isTableWall(grid, x, rect.top, rect.bottom)) continue;
    // Two boxes side by side: each keeps its own border.
    const twoBoxes = drawn && drawnShare(grid, rect, x + 1) >= WALL;
    if (!drawn) {
      let painted = 0;
      for (let y = rect.top; y < rect.bottom; y++) if (grid.bgs[y]![x] !== grid.bgs[y]![x - 1]) painted++;
      if (painted < height * WALL) continue;
    }
    columns.push({ ...rect, left, right: twoBoxes ? x + 1 : x });
    left = drawn ? x + 1 : x;
  }
  columns.push({ ...rect, left });
  return columns.filter((column) => !isBlank(grid, column));
}

/**
 * The panel being worked in, when the screen has more than one side by side: a
 * sidebar, or a tmux split. The cursor is in it, drawn or not.
 */
export function mainColumn(
  grid: Grid,
  cursor: { x: number; y: number },
): { main: Rect; rest: Rect[] } | null {
  if (grid.rows < 8) return null;
  const columns = columnsOf(grid, whole(grid));
  if (columns.length < 2) return null;
  const main =
    columns.find((column) => cursor.x >= column.left && cursor.x < column.right) ??
    columns.reduce((a, b) => (b.right - b.left > a.right - a.left ? b : a));
  return { main, rest: columns.filter((column) => column !== main) };
}

/** Rectangles painted in one colour, lying free on the screen: pop-up dialogs. */
export function floatingRects(grid: Grid): Rect[] {
  const seen = new Map<string, { left: number; right: number; count: number }>();
  for (const paint of grid.bgs) {
    for (let from = 0; from < grid.cols; ) {
      let to = from + 1;
      while (to < grid.cols && paint[to] === paint[from]) to++;
      if (from > 0 && to < grid.cols && to - from >= 24) {
        const known = seen.get(`${from}:${to}`);
        if (known) known.count++;
        else seen.set(`${from}:${to}`, { left: from, right: to, count: 1 });
      }
      from = to;
    }
  }
  const stands = (y: number, x: number) => grid.bgs[y]![x] !== grid.bgs[y]![x - 1];
  return [...seen.values()]
    .filter(({ count }) => count >= 4)
    .sort((a, b) => b.count - a.count)
    .slice(0, 4)
    .map(({ left, right }) => {
      let best = { top: 0, bottom: 0 };
      for (let y = 0; y < grid.rows; y++) {
        const top = y;
        while (y < grid.rows && stands(y, left) && stands(y, right)) y++;
        if (y - top > best.bottom - best.top) best = { top, bottom: y };
      }
      return { ...best, left, right };
    });
}

/** Without the empty rows and columns around it. */
function shrink(grid: Grid, rect: Rect): Rect | null {
  const out = { ...rect };
  while (out.top < out.bottom && isBlank(grid, { ...out, bottom: out.top + 1 })) out.top++;
  while (out.top < out.bottom && isBlank(grid, { ...out, top: out.bottom - 1 })) out.bottom--;
  if (out.top === out.bottom) return null;
  while (isBlank(grid, { ...out, right: out.left + 1 })) out.left++;
  while (isBlank(grid, { ...out, left: out.right - 1 })) out.right--;
  return out;
}

/** What a border says between its lines: `╭─ Files ───╮` is "Files". */
const borderTitle = (text: string) =>
  text.replace(new RegExp(`${LEVEL.source}|${CORNER.source}|${UPRIGHT.source}`, "gu"), " ").replace(/\s+/gu, " ").trim();

/** The title in a row that is a border, or null when the row is something else. */
function titleOf(text: string): string | null {
  const row = [...text.trim()];
  const isBorder = (char = "") => LEVEL.test(char) || CORNER.test(char);
  if (!isBorder(row[0])) return null;
  const level = row.filter((char) => LEVEL.test(char)).length;
  const whole = isBorder(row[row.length - 1]) ? level >= 3 : level >= Math.max(4, row.length * 0.4);
  return whole ? borderTitle(row.join("")) : null;
}

/** Without the border a box draws around it - all of it, or the sides it does
 *  not share with its neighbour. Null when nothing is drawn around it. */
function unframe(grid: Grid, rect: Rect, left: boolean, right: boolean): { inside: Rect; title: string } {
  const rowText = (y: number) => grid.chars[y]!.slice(rect.left, rect.right).join("");
  const title = titleOf(rowText(rect.top));
  return {
    inside: {
      top: rect.top + (title === null ? 0 : 1),
      bottom: rect.bottom - (titleOf(rowText(rect.bottom - 1)) === null ? 0 : 1),
      left: rect.left + (left ? 1 : 0),
      right: rect.right - (right ? 1 : 0),
    },
    title: title ?? "",
  };
}

/** A table drawn with lines, and nothing else: it stays in one piece. */
function isDrawnTable(grid: Grid, rect: Rect): boolean {
  const top = grid.chars[rect.top]!.slice(rect.left, rect.right).join("");
  if (!/^[┌╭┏╔].*[┬┳╦].*[┐╮┓╗]$/u.test(top)) return false;
  return grid.chars.slice(rect.top, rect.bottom).some((row) => row.slice(rect.left, rect.right).some((char) => CROSSING.test(char)));
}

/** The tallest stretch of rows that is split in two, when the whole is not. */
function splitRows(grid: Grid, rect: Rect): { top: number; bottom: number } | null {
  let best = { top: 0, bottom: 0 };
  for (let x = rect.left + MIN_PANE; x <= rect.right - MIN_PANE; x++) {
    for (let y = rect.top; y < rect.bottom; y++) {
      const top = y;
      // Not `|`: a few rows of it are a table typed in plain characters.
      while (y < rect.bottom && grid.chars[y]![x] !== "|" && isDrawnWall(grid.chars[y]![x]!)) y++;
      if (y - top > best.bottom - best.top && !isTableWall(grid, x, top, y)) best = { top, bottom: y };
    }
  }
  const height = best.bottom - best.top;
  return height >= MIN_WALL_ROWS && height < rect.bottom - rect.top ? best : null;
}

/** Take the screen apart into panels, in reading order. */
function panels(grid: Grid): Array<{ rect: Rect; title: string }> {
  const out: Array<{ rect: Rect; title: string }> = [];
  const cut = (area: Rect, title: string, depth: number): void => {
    const rect = shrink(grid, area);
    if (!rect) return;
    /** The rows that belong together, and what stands above and below them. */
    const cutRows = (top: number, bottom: number) => {
      cut({ ...rect, bottom: top }, title, depth + 1);
      cut({ ...rect, top, bottom }, top === rect.top ? title : "", depth + 1);
      cut({ ...rect, top: bottom }, "", depth + 1);
    };
    /** A title or a command line may run past the walls, above or below them. */
    const cutLoose = (walled: (y: number) => boolean): boolean => {
      let { top, bottom } = rect;
      while (top < bottom && !walled(top)) top++;
      while (bottom > top && !walled(bottom - 1)) bottom--;
      if (top === bottom || (top === rect.top && bottom === rect.bottom)) return false;
      cutRows(top, bottom);
      return true;
    };
    if (depth < MAX_DEPTH && !isDrawnTable(grid, rect)) {
      const columns = columnsOf(grid, rect);
      if (columns.length > 1) {
        if (cutLoose((y) => columns.some(({ left }) => left > rect.left && isWall(grid, y, left)))) return;
        columns.forEach((column, i) => cut(column, i === 0 ? title : "", depth + 1));
        return;
      }
      if (rect.bottom - rect.top >= 2 && rect.right - rect.left >= 4) {
        const left = drawnShare(grid, rect, rect.left) >= WALL;
        const right = drawnShare(grid, rect, rect.right - 1) >= WALL;
        if (left || right) {
          const drawn = (y: number) => isDrawnWall(grid.chars[y]![left ? rect.left : rect.right - 1]!);
          if (cutLoose(drawn)) return;
          const framed = unframe(grid, rect, left, right);
          return cut(framed.inside, framed.title || title, depth + 1);
        }
      }
      const split = splitRows(grid, rect);
      if (split) return cutRows(split.top, split.bottom);
    }
    out.push({ rect, title });
  };
  cut(whole(grid), "", 0);
  return out;
}

const block = (kind: ReaderBlockKind, lines: ReaderLine[]): ReaderBlock => ({
  kind,
  lines,
  key: keyOf(kind, lines),
});

/** Rows as paragraphs; ones that line up in columns stay lined up. */
function panelBlocks(rows: Row[]): ReaderBlock[] {
  const blocks: ReaderBlock[] = [];
  let part: Row[] = [];
  const flush = () => {
    if (part.length === 0) return;
    const margin = Math.min(...part.map((row) => indentOf(row.text)));
    const lines = part.map((row) => row.runs);
    const columns = part.length >= 3 && margin < 40 ? squeezeColumns(lines, 2) : null;
    blocks.push(columns ? block("table", columns) : block("plain", lines.map(squeezeSpaces)));
    part = [];
  };
  const table: ReaderLine[] = [];
  const flushTable = () => {
    if (table.length === 0) return;
    blocks.push(block("table", squeezeColumns(table, 1, /[\s─━]/u) ?? [...table]));
    table.length = 0;
  };
  for (const row of rows) {
    if (isTableRow(row.text)) {
      flush();
      table.push(slice(row.runs, indentOf(row.text)));
      continue;
    }
    flushTable();
    const hasCursor = row.runs.some((run) => run.cursor);
    // The border between two boxes stacked in one panel.
    const title = titleOf(row.text);
    if (title !== null) {
      flush();
      if (title) blocks.push(block("note", [[{ text: title }]]));
    } else if (!hasCursor && (row.text === "" || isRule(row) || /^\s*~$/u.test(row.text))) {
      flush(); // `~`: the rows below the end of a file in vi
    } else part.push(row);
  }
  flush();
  flushTable();
  return blocks;
}

/** A full-screen program as text. `cursor` is null while it hides its cursor. */
export function readPanels(
  buffer: BufferLike,
  grid: Grid,
  cursor: { x: number; y: number } | null,
): ReaderBlock[] {
  const paint = new Map<number, number>();
  for (const bg of grid.bgs.flat()) paint.set(bg, (paint.get(bg) ?? 0) + 1);
  const page = [...paint].reduce((a, b) => (b[1] > a[1] ? b : a), [-1, 0])[0];
  const options = {
    cursor: cursor ? { x: cursor.x, y: cursor.y + grid.base } : undefined,
    darkPage: page >= 0x1000000 || !isPale(page),
  };
  // The cursor counts as something to show, wherever it stands.
  if (cursor && grid.chars[cursor.y]?.[cursor.x]?.trim() === "") grid.chars[cursor.y]![cursor.x] = "_";
  return panels(grid).flatMap(({ rect, title }) => {
    const rows = readRect(
      buffer,
      { ...rect, top: rect.top + grid.base, bottom: rect.bottom + grid.base },
      options,
    );
    const blocks = panelBlocks(rows);
    return title ? [block("note", [[{ text: title }]]), ...blocks] : blocks;
  });
}
