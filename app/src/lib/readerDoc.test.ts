import { describe, expect, it } from "vitest";
import {
  docText,
  readDoc,
  reuseBlocks,
  type BufferLike,
  type CellLike,
  type LineLike,
  type ReaderDoc,
} from "./readerDoc";

interface Style {
  fg?: number; // rgb
  bg?: number; // rgb
  bold?: boolean;
  dim?: boolean;
  invisible?: boolean;
}
type Span = string | [string, Style];
interface FakeRow {
  spans: Span[];
  wrapped?: boolean;
}

const cell = (char: string, width: number, style: Style): CellLike => ({
  getChars: () => char,
  getWidth: () => width,
  isFgDefault: () => style.fg === undefined,
  isFgRGB: () => style.fg !== undefined,
  getFgColor: () => style.fg ?? 0,
  isBgDefault: () => style.bg === undefined,
  isBgRGB: () => style.bg !== undefined,
  getBgColor: () => style.bg ?? 0,
  isBold: () => (style.bold ? 1 : 0),
  isDim: () => (style.dim ? 1 : 0),
  isInvisible: () => (style.invisible ? 1 : 0),
});

/** A terminal grid. Wide (CJK) characters take two cells, as xterm stores them. */
function screen(rows: Array<string | FakeRow>, cols: number, cursorY?: number): BufferLike {
  const lines: LineLike[] = rows.map((row) => {
    const { spans, wrapped = false } = typeof row === "string" ? { spans: [row] } : row;
    const cells: CellLike[] = [];
    for (const span of spans) {
      const [text, style] = typeof span === "string" ? [span, {}] : span;
      for (const char of text) {
        const wide = /[\u3000-\u9fff\uac00-\ud7af]/u.test(char);
        cells.push(cell(char, wide ? 2 : 1, style));
        if (wide) cells.push(cell("", 0, style));
      }
    }
    while (cells.length < cols) cells.push(cell("", 1, {}));
    return { isWrapped: wrapped, length: cells.length, getCell: (x) => cells[x] };
  });
  return { length: lines.length, baseY: 0, cursorY, getLine: (y) => lines[y] };
}

const COLS = 80;
const EDGE = "─".repeat(COLS);
const read = (rows: Array<string | FakeRow>, cols = COLS, maxRows = 1000) =>
  readDoc(screen(rows, cols), cols, maxRows);
const shape = (doc: ReaderDoc) =>
  doc.blocks.map((block) => [
    block.kind,
    block.lines.map((line) => line.map((run) => run.text).join("")).join("\n"),
  ]);

const INPUT = [EDGE, "❯ ", EDGE, "  ⏸ manual mode on      ? for shortcuts"];
const QUESTION = [
  EDGE,
  " Bash command",
  " Check greet.js for errors",
  "╌".repeat(COLS),
  " node --check greet.js",
  "╌".repeat(COLS),
  " Do you want to proceed?",
  " ❯ 1. Yes",
  "   2. Yes, and don't ask again for this command in the folder called somewhere",
  "      deep/inside",
  "   3. No",
  "",
  " esc to cancel",
];

describe("agent layout", () => {
  it("splits a conversation and re-joins lines the laptop window broke", () => {
    const doc = read([
      "❯ why does it fail?",
      "",
      "⏺ The host commits the next token before the phone has confirmed it, so a",
      "  phone that misses one message is refused.",
      "",
      "  1. Keep the old token",
      "  2. Retry",
      "",
      "⏺ Edit(src/handshake.rs)",
      "  ⎿  Added 1 line",
      "       41 + commit();",
      "",
      "✻ Worked for 3s",
      "",
      ...INPUT,
    ]);
    expect(doc.layout).toBe("agent");
    expect(shape(doc)).toEqual([
      ["user", "why does it fail?"],
      [
        "say",
        "The host commits the next token before the phone has confirmed it, so a phone that misses one message is refused.\n\n1. Keep the old token\n2. Retry",
      ],
      ["tool", "Edit(src/handshake.rs)"],
      ["output", "Added 1 line\n  41 + commit();"],
      ["note", "Worked for 3s"],
    ]);
    expect(doc.draft).toBe("");
    expect(doc.status).toBe("manual mode on · ? for shortcuts");
    expect(doc.menu).toBeNull();
  });

  it("accepts the ● marker used outside macOS", () => {
    expect(shape(read(["● Done.", ...INPUT]))).toEqual([["say", "Done."]]);
  });

  it("shows text waiting in the input box, over several rows", () => {
    expect(read([EDGE, "❯ half typed", "  message", EDGE]).draft).toBe("half typed message");
  });

  it("keeps nested indentation inside a reply", () => {
    expect(shape(read(["⏺ Points:", "  - one", "    - nested", ...INPUT]))[0]![1]).toBe(
      "Points:\n- one\n  - nested",
    );
  });

  it("keeps a table whole and returns to prose after it", () => {
    const doc = read(["⏺ Compare:", "  ┌───┬───┐", "  │ a │ b │", "  └───┴───┘", "", "  That is all.", ...INPUT]);
    expect(shape(doc)).toEqual([
      ["say", "Compare:"],
      ["table", "┌───┬───┐\n│ a │ b │\n└───┴───┘"],
      ["say", "That is all."],
    ]);
  });

  it("strips a drawn box around text", () => {
    const top = `╭${"─".repeat(COLS - 2)}╮`;
    const bottom = `╰${"─".repeat(COLS - 2)}╯`;
    const row = (text: string) => `│ ${text.padEnd(COLS - 4)} │`;
    expect(read([top, row("> typed"), bottom]).draft).toBe("typed");
  });

  it("shows rows it does not recognise instead of dropping them", () => {
    const doc = read(["$ make", "cc -o app main.c", "⏺ Built.", ...INPUT]);
    expect(shape(doc)).toEqual([
      ["plain", "$ make\ncc -o app main.c"],
      ["say", "Built."],
    ]);
  });

  it("does not show a slash-command pop-up as a status line", () => {
    expect(read([EDGE, "❯ /", EDGE, "  /clear  a", "  /model  b", "  /help  c"]).status).toBe("");
  });

  it("drops the older copy when the agent repaints from its banner", () => {
    const banner = ["▐▛█▜▌  Agent v2", "       /work"];
    const start = [...banner, "", "❯ hi", "", "⏺ Reading"];
    const doc = read([...start, ...start, "", "⏺ Finished", ...INPUT]);
    expect(shape(doc)).toEqual(shape(read([...start, "", "⏺ Finished", ...INPUT])));
    expect(shape(doc).filter(([, text]) => text === "hi")).toHaveLength(1);
  });

  it("knows the older copy by its words when the reprint is coloured differently", () => {
    const start = (...reply: Span[]) => ["▐▛█▜▌ Agent v2", "", "❯ hi", "", { spans: ["⏺ ", ...reply] }];
    const grey = (text: string): Span => [text, { fg: 0xa8a8a8 }];
    const old = start(grey("Read 1 file (ctrl+o)"));
    const again = start(grey("Read"), " ", grey("1"), " ", grey("file"), " ", grey("(ctrl+o)"));
    const texts = shape(read([...old, ...again, "", "⏺ Finished", ...INPUT])).map(([, text]) => text);
    expect(texts).toEqual(["Agent v2", "hi", "Read 1 file (ctrl+o)", "Finished"]);
  });

  it("keeps two runs of the agent that were not a repaint", () => {
    const run = (text: string) => ["▐▛█▜▌ Agent v2", "", `❯ ${text}`];
    const texts = shape(read([...run("one"), "", ...run("two"), "", ...INPUT])).map(([, text]) => text);
    expect(texts).toEqual(["Agent v2", "one", "Agent v2", "two"]);
  });
});

describe("questions", () => {
  const TICKS = (at: number) =>
    [
      "  Which checks should run?",
      "    1. [✔] Lint",
      "           Style rules",
      "    2. [ ] Tests",
      "           Unit tests",
      "       Next",
    ].map((row, i) => (i === at ? `  ❯${row.slice(3)}` : row));

  it("offers the button under a tick list, wherever the highlight is", () => {
    const labels = (at: number) =>
      read(["⏺ Hm.", "", EDGE, ...TICKS(at), "", "  esc to cancel"]).menu!.options.map(
        ({ label, detail, steps }) => [label, detail, steps],
      );
    expect(labels(1)).toEqual([
      ["1. [✔] Lint", "Style rules", 0],
      ["2. [ ] Tests", "Unit tests", 1],
      ["Next", "", 2],
    ]);
    expect(labels(5)).toEqual([
      ["1. [✔] Lint", "Style rules", -2],
      ["2. [ ] Tests", "Unit tests", -1],
      ["Next", "", 0],
    ]);
  });

  it("drops a question whose program has quit", () => {
    const rows = ["⏺ Let me check.", "", ...QUESTION];
    const at = (extra: string[], cursor: number, hidden = false) =>
      readDoc(screen([...rows, ...extra], COLS, cursor), COLS, 1000, hidden).menu;
    const end = rows.length;
    expect(at([], rows.findIndex((row) => row.includes("❯ 1.")))).not.toBeNull();
    // Parked on the empty line after the last one, as some programs leave it.
    expect(at(["", ""], end + 1)).not.toBeNull();
    expect(at([], end - 1, true)).not.toBeNull();
    // A shell prompt below it, or a command's output.
    expect(at(["", "me@mac ~ %"], end + 1)).toBeNull();
    expect(at(["", "me@mac ~ %"], end + 1, true)).toBeNull(); // it crashed
    expect(at(["", "a", "b", "c", "d", "e", ""], end + 6)).toBeNull();
  });

  it("shows shell output again after the agent quit and left its input box", () => {
    const rows = ["⏺ Bye", "", ...INPUT, "$ ls", "greet.js", "$ "];
    const doc = readDoc(screen(rows, COLS, rows.length - 1), COLS, 1000);
    expect(doc.draft).toBeNull();
    expect(docText(doc)).toContain("greet.js");
  });

  it("treats a list of commands as typing, not as a question", () => {
    const list = ["  ❯ /exit      Exit the CLI", "    /context   Show what fills the context"];
    const typed = [EDGE, "❯ /ex", EDGE];
    const below = readDoc(screen(["⏺ Hi", "", ...typed, ...list], COLS, 3), COLS, 1000);
    const above = readDoc(screen(["⏺ Hi", "", ...list, ...typed, "  ? for shortcuts"], COLS, 5), COLS, 1000);
    for (const doc of [below, above]) {
      expect(doc.menu).toBeNull();
      expect(doc.draft).toBe("/ex");
      expect(shape(doc)).toEqual([["say", "Hi"]]);
    }
  });

  it("reads what is asked, the options, and how far each is from the highlight", () => {
    const { menu, draft } = read(["⏺ Let me check.", "", ...QUESTION]);
    expect(draft).toBeNull();
    expect(menu!.lines.map((line) => [line.runs.map((run) => run.text).join(""), line.code])).toEqual([
      ["Bash command", false],
      ["Check greet.js for errors", false],
      ["node --check greet.js", true],
      ["Do you want to proceed?", false],
    ]);
    expect(menu!.options).toEqual([
      { label: "1. Yes", detail: "", selected: true, steps: 0 },
      {
        label: "2. Yes, and don't ask again for this command in the folder called somewhere deep/inside",
        detail: "",
        selected: false,
        steps: 1,
      },
      { label: "3. No", detail: "", selected: false, steps: 2 },
    ]);
    expect(menu!.hint).toBe("esc to cancel");
  });

  it("counts upward when a later option is highlighted, and keeps the same question", () => {
    const moved = QUESTION.map((row) =>
      row === " ❯ 1. Yes" ? "   1. Yes" : row === "   3. No" ? " ❯ 3. No" : row,
    );
    const { menu } = read(moved);
    expect(menu!.options.map((option) => option.steps)).toEqual([-2, -1, 0]);
    expect(menu!.question).toBe(read(QUESTION).menu!.question);
  });

  it("separates a description from its option, and reads past a divider", () => {
    const { menu } = read([
      EDGE,
      "Which database?",
      "❯ 1. SQLite",
      "     One file",
      "  2. Postgres",
      "     Needs a server",
      EDGE.slice(0, 40),
      "  3. Chat about this",
    ]);
    expect(menu!.options.map(({ label, detail }) => [label, detail])).toEqual([
      ["1. SQLite", "One file"],
      ["2. Postgres", "Needs a server"],
      ["3. Chat about this", ""],
    ]);
  });

  it("never reads a wrapped message in the transcript as a question", () => {
    const doc = read([
      "❯ please explain this again in more detail because I want to be sure that I am",
      "  following every step",
      "",
      "⏺ Sure.",
    ]);
    expect(doc.menu).toBeNull();
  });

  it("has no question while the input box is showing", () => {
    expect(read([...QUESTION, "", "⏺ Ran it.", ...INPUT]).menu).toBeNull();
  });
});

describe("plain layout", () => {
  it("leaves shell output alone", () => {
    const doc = read(["$ ls -la", "drwxr-xr-x  5 me  staff   160 src", "", "$ "]);
    expect(doc.layout).toBe("plain");
    expect(docText(doc)).toBe("$ ls -la\ndrwxr-xr-x  5 me  staff   160 src\n\n$");
  });

  it("joins a soft-wrapped line back into one", () => {
    const doc = read(["x".repeat(COLS), { spans: ["yy"], wrapped: true }, "next"]);
    expect(docText(doc)).toBe(`${"x".repeat(COLS)}yy\nnext`);
  });

  it("does not take a shell theme's separators for an agent", () => {
    expect(read([EDGE, "❯ ls", "a.txt", EDGE, "❯ "]).layout).toBe("plain");
  });

  it("reads a bounded window and says when there is more", () => {
    const rows = Array.from({ length: 50 }, (_, i) => `line ${i}`);
    const doc = read(rows, COLS, 10);
    expect(doc.hasEarlier).toBe(true);
    expect(docText(doc).split("\n")).toHaveLength(10);
    expect(read(rows, COLS, 50).hasEarlier).toBe(false);
  });

  it("does not start in the middle of a wrapped line", () => {
    const doc = read(["a".repeat(COLS), { spans: ["bbb"], wrapped: true }, "c"], COLS, 2);
    expect(docText(doc).startsWith("a")).toBe(true);
  });

  it("is empty for an empty screen", () => {
    expect(read(["", "", ""]).blocks).toEqual([]);
  });
});

describe("text and colour", () => {
  const firstLine = (row: FakeRow) => read([row]).blocks[0]!.lines[0]!;

  it("keeps readable colours and drops ones made for a light background", () => {
    const line = firstLine({ spans: [["ok", { fg: 0x4eba65 }], ["dark", { fg: 0x202020 }]] });
    expect(line[0]).toEqual({ text: "ok", color: "#4eba65" });
    expect(line[1]).toEqual({ text: "dark", dim: true });
  });

  it("keeps a dark diff background but not a pale one", () => {
    const line = firstLine({ spans: [["-", { bg: 0x7a2936 }], ["+", { bg: 0xffffff }]] });
    expect(line[0]!.background).toBe("#7a2936");
    expect(line[1]!.background).toBeUndefined();
  });

  it("never reveals concealed text", () => {
    const line = firstLine({ spans: ["pin ", ["1234", { invisible: true }], " end"] });
    expect(line.map((run) => run.text).join("")).toBe("pin      end");
  });

  it("drops characters that make text read as something else", () => {
    const line = firstLine({ spans: ["rm \u202egpj.x"] });
    expect(line.map((run) => run.text).join("")).toBe("rm  gpj.x");
  });

  it("does not split wide characters", () => {
    expect(docText(read([{ spans: ["日本 ok"] }]))).toBe("日本 ok");
  });
});

describe("reuseBlocks", () => {
  it("keeps the same object for unchanged blocks, once each", () => {
    const rows = ["⏺ same", "", "⏺ same", "", "✻ 1s", ...INPUT];
    const before = read(rows);
    const after = reuseBlocks(before, read(rows.map((row) => (row === "✻ 1s" ? "✻ 2s" : row))));
    expect(after.blocks[0]).toBe(before.blocks[0]);
    expect(after.blocks[1]).toBe(before.blocks[1]);
    expect(after.blocks[1]).not.toBe(after.blocks[0]);
    expect(after.blocks[2]).not.toBe(before.blocks[2]);
  });
});
