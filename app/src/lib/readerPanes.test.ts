import { describe, expect, it } from "vitest";
import { readDoc, type BufferLike, type CellLike, type ReaderDoc } from "./readerDoc";
import { lineText } from "./readerRows";

const cell = (char: string, inverse = false): CellLike => ({
  getChars: () => char,
  getWidth: () => 1,
  isFgDefault: () => true,
  isFgRGB: () => false,
  getFgColor: () => 0,
  isBgDefault: () => true,
  isBgRGB: () => false,
  getBgColor: () => 0,
  isBold: () => 0,
  isDim: () => 0,
  isInvisible: () => 0,
  isInverse: () => (inverse ? 1 : 0),
});

/** A full-screen program; text between ‹ and › is reversed. */
function app(rows: string[], cursor?: [number, number]): ReaderDoc {
  const lines = rows.map((row) => {
    let inverse = false;
    const cells: CellLike[] = [];
    for (const char of row) {
      if (char === "‹" || char === "›") inverse = char === "‹";
      else cells.push(cell(char, inverse));
    }
    return cells;
  });
  const cols = Math.max(...lines.map((line) => line.length));
  const buffer: BufferLike = {
    type: "alternate",
    length: rows.length,
    baseY: 0,
    cursorX: cursor?.[0] ?? 0,
    cursorY: cursor?.[1] ?? 0,
    getLine: (y) =>
      lines[y] && { isWrapped: false, length: cols, getCell: (x) => lines[y]![x] ?? cell(" ") },
  };
  return readDoc(buffer, cols, 400, cursor === undefined);
}
const shape = (doc: ReaderDoc) =>
  doc.blocks.map((block) => [block.kind, block.lines.map(lineText).join("\n")]);

const LAZYGIT = [
  "╭─[1]─Status─────────────╮╭─Unstaged changes─────────────────────────────╮",
  "│ ✓ demo → main          ││ diff --git a/greet.js b/greet.js             │",
  "╰────────────────────────╯│ @@ -1,3 +1,3 @@                              │",
  "╭─[2]─Files────────1 of 2╮│ -export function greet(name) {               │",
  '│‹ M greet.js             ›││ +export function greet(name = "friend") {    │',
  "│ ?? notes.md            ││    return \"Hello \" + name;                   │",
  "╰────────────────────────╯│  }                                           │",
  "╭─[3]─Local branches─────╮│                                              │",
  "│ * main                 ││                                              │",
  "╰────────────────────────╯╰──────────────────────────────────────────────╯",
  " Commit: c | Stash: s | Reset: D | Keybindings: ?                   0.68.0",
];

describe("a full-screen program nobody taught this app", () => {
  it("puts boxes that stand side by side one under the other", () => {
    const doc = app(LAZYGIT);
    expect(doc.layout).toBe("plain");
    expect(shape(doc)).toEqual([
      ["note", "[1] Status"],
      ["plain", " ✓ demo → main"],
      ["note", "[2] Files 1 of 2"],
      ["plain", " M greet.js\n ?? notes.md"],
      ["note", "[3] Local branches"],
      ["plain", " * main"],
      ["note", "Unstaged changes"],
      [
        "plain",
        [
          "diff --git a/greet.js b/greet.js",
          "@@ -1,3 +1,3 @@",
          "-export function greet(name) {",
          '+export function greet(name = "friend") {',
          '   return "Hello " + name;',
          " }",
        ].join("\n"),
      ],
      ["plain", "Commit: c | Stash: s | Reset: D | Keybindings: ?   0.68.0"],
    ]);
  });

  it("keeps the highlight, and never makes a button of it", () => {
    const doc = app(LAZYGIT);
    expect(doc.menu).toBeNull();
    const files = doc.blocks.find((block) => lineText(block.lines[0]!).includes("greet.js"))!;
    expect(files.lines[0]!.some((run) => run.background && run.text.includes("greet.js"))).toBe(true);
  });

  it("keeps a table lined up and brings its columns together", () => {
    const doc = app([
      "PID        COMMAND             CPU          MEM",
      "101        node                12.0         80M",
      "22         python3             3.1          1G",
      "",
      "q quits",
    ]);
    expect(shape(doc)).toEqual([
      ["table", "PID  COMMAND  CPU   MEM\n101  node     12.0  80M\n22   python3  3.1   1G"],
      ["plain", "q quits"],
    ]);
  });

  it("shows where the cursor is in an editor, also on an empty line", () => {
    const doc = app(["const a = 1;", "", "const b = 2;", "~", "~", "~", '"demo.js" 3L'], [0, 1]);
    const cursors = doc.blocks.flatMap((block) => block.lines).filter((line) => line.some((run) => run.cursor));
    expect(cursors).toHaveLength(1);
    expect(lineText(cursors[0]!)).toBe(" ");
    expect(JSON.stringify(shape(doc))).not.toContain("~");
  });

  it("does not cut a drawn table into panels", () => {
    const table = [
      "┌──────────────────────┬──────────────────────┐",
      "│ Name                 │ Size                 │",
      "├──────────────────────┼──────────────────────┤",
      "│ readme               │ 12                   │",
      "└──────────────────────┴──────────────────────┘",
    ];
    expect(shape(app(["Files", "", ...table]))).toEqual([
      ["plain", "Files"],
      [
        "table",
        [
          "┌─────────┬───────┐",
          "│ Name    │ Size  │",
          "├─────────┼───────┤",
          "│ readme  │ 12    │",
          "└─────────┴───────┘",
        ].join("\n"),
      ],
    ]);
  });

  it("finds a coding agent in one half of a split terminal", () => {
    const left = [
      "❯ why does it fail?",
      "",
      "⏺ The test has no input.",
      "",
      "─".repeat(40),
      "❯ half typed",
      "─".repeat(40),
      "  ? for shortcuts",
    ];
    const right = ["$ npm test", "", "1 failed", "", "$", "", "", ""];
    const doc = app([
      ...left.map((text, i) => `${text.padEnd(40)}│${right[i]!.padEnd(40)}`),
      `[0] 0:agent*${" ".repeat(60)}13:40`,
    ]);
    expect(doc.layout).toBe("agent");
    expect(doc.draft).toBe("half typed");
    expect(shape(doc)).toEqual([
      ["user", "why does it fail?"],
      ["say", "The test has no input."],
    ]);
    expect(doc.side.map(lineText)).toContain("1 failed");
  });

  it("copes with an empty screen", () => {
    expect(app(["", "", ""]).blocks).toEqual([]);
  });
});
