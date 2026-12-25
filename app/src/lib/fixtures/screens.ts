/**
 * Real screens of OpenCode 2.6.6 and Codex 0.179.0, recorded against a stand-in
 * AI server in an empty folder, so there is no account or private text in them.
 * Tests read them as cells; the design workbench plays them as terminal output.
 *
 * One JSON row is one screen row: `[style, text]` or `[style, character, count]`,
 * a style being the tail of an SGR sequence.
 */
import type { BufferLike, CellLike, LineLike } from "../readerRows";
import data from "./agentScreens.json";

export type ScreenName = keyof typeof data.screens;
interface Recorded {
  cols: number;
  rows: number;
  fullScreen: boolean;
  cursor: number[];
  cursorHidden: boolean;
  lines: Array<Array<Array<number | string>>>;
}
export const recorded = (name: ScreenName): Recorded => data.screens[name];

const spans = (line: Array<Array<number | string>>) =>
  line.map(([style, text, count]) => ({
    style: data.styles[style as number]!,
    text: String(text).repeat(Number(count ?? 1)),
  }));

/** The screen as the bytes a terminal would draw it from. */
export function screenBytes(name: ScreenName): string {
  const { fullScreen, cursor, cursorHidden, lines, rows } = recorded(name);
  const [x = 0, y = 0] = cursor;
  const drawn = lines.map((line) => spans(line).map(({ style, text }) => `\x1b[0${style}m${text}`).join(""));
  // Unlike a full-screen program's, this screen may have scrolled.
  const top = fullScreen ? 0 : Math.max(0, lines.length - rows);
  return (
    `\x1b[?${fullScreen ? "1049" : "25"}h\x1b[?25l\x1b[H\x1b[2J${drawn.join("\x1b[0m\r\n")}` +
    `\x1b[0m\x1b[${y - top + 1};${x + 1}H${cursorHidden ? "" : "\x1b[?25h"}\x1b[?2004h`
  );
}

function cellOf(char: string, sgr: string): CellLike {
  const codes = sgr.split(";").slice(1).map(Number);
  let fg: [mode: number, value: number] | null = null;
  let bg: [mode: number, value: number] | null = null;
  const set = new Set<number>();
  for (let i = 0; i < codes.length; i++) {
    const code = codes[i]!;
    if (code !== 38 && code !== 48) {
      set.add(code);
      continue;
    }
    const rgb = codes[i + 1] === 2;
    const value = rgb
      ? (codes[i + 2]! << 16) | (codes[i + 3]! << 8) | codes[i + 4]!
      : codes[i + 2]!;
    if (code === 38) fg = [rgb ? 2 : 5, value];
    else bg = [rgb ? 2 : 5, value];
    i += rgb ? 4 : 2;
  }
  const flag = (code: number) => (set.has(code) ? 1 : 0);
  return {
    getChars: () => char,
    getWidth: () => 1,
    isFgDefault: () => fg === null,
    isFgRGB: () => fg?.[0] === 2,
    getFgColor: () => fg?.[1] ?? 0,
    isBgDefault: () => bg === null,
    isBgRGB: () => bg?.[0] === 2,
    getBgColor: () => bg?.[1] ?? 0,
    isBold: () => flag(1),
    isDim: () => flag(2),
    isInverse: () => flag(7),
    isInvisible: () => 0,
  };
}

/** The screen as the cells xterm would hold. Every character here is one wide. */
export function screenBuffer(name: ScreenName): BufferLike {
  const { cols, rows, fullScreen, cursor, lines } = recorded(name);
  const blank = cellOf(" ", "");
  const read = Array.from({ length: Math.max(rows, lines.length) }, (_, y): LineLike => {
    const cells = spans(lines[y] ?? []).flatMap(({ style, text }) => [...text].map((char) => cellOf(char, style)));
    while (cells.length < cols) cells.push(blank);
    return { isWrapped: false, length: cols, getCell: (x) => cells[x] };
  });
  return {
    type: fullScreen ? "alternate" : "normal",
    length: read.length,
    baseY: 0,
    cursorX: cursor[0],
    cursorY: cursor[1],
    getLine: (y) => read[y],
  };
}
