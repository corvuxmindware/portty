import { describe, expect, it } from "vitest";
import { readDoc, type ReaderDoc } from "./readerDoc";
import { lineText, type BufferLike } from "./readerRows";
import { recorded, screenBuffer, type ScreenName } from "./fixtures/screens";

const read = (name: ScreenName): ReaderDoc => {
  const { cols, cursorHidden } = recorded(name);
  return readDoc(screenBuffer(name), cols, 400, cursorHidden);
};
const shape = (doc: ReaderDoc) =>
  doc.blocks.map((block) => [block.kind, block.lines.map(lineText).join("\n")]);
const options = (doc: ReaderDoc) =>
  doc.menu?.options.map(({ label, steps }) => [label, steps]);
const asked = (doc: ReaderDoc) =>
  doc.menu?.lines.map((line) => `${line.code ? "# " : ""}${lineText(line.runs)}`);

describe("OpenCode", () => {
  it("reads messages, replies and what was done, without bars, padding or tabs", () => {
    const doc = read("opencode-table");
    expect(doc.layout).toBe("agent");
    expect(shape(doc).slice(1)).toEqual([
      ["note", "Build · Demo model · 481ms · 179.8 tok/s"],
      ["user", "show a table"],
      ["say", "Here is the comparison:"],
      [
        "table",
        [
          "┌───────────┬──────────────────────┬─────────┐",
          "│ Option    │ Speed                │ Cost    │",
          "├───────────┼──────────────────────┼─────────┤",
          "│ SQLite    │ Fast for one user    │ Free    │",
          "├───────────┼──────────────────────┼─────────┤",
          "│ Postgres  │ Fast for many users  │ Server  │",
          "└───────────┴──────────────────────┴─────────┘",
        ].join("\n"),
      ],
      ["say", "I would start with SQLite."],
      ["note", "Build · Demo model · 179ms · 536.9 tok/s"],
    ]);
    expect(doc.side.map(lineText)).toEqual(["Greeting fix"]);
  });

  it("re-joins lines the laptop window broke and keeps code apart", () => {
    const reply = shape(read("opencode-reply")).find(([kind]) => kind === "say")![1]!;
    expect(reply.split("\n")[0]).toBe(
      "The function returns the wrong text when nobody passes a name, because an undefined value is joined to the greeting. I suggest a default value, which keeps every existing call working and needs no change anywhere else.",
    );
    expect(reply).toContain('export function greet(name = "friend") {\n  return "Hello " + name;\n}');
  });

  it("knows the hint in an empty input box from text that is waiting there", () => {
    expect(read("opencode-home").draft).toBe("");
    expect(read("opencode-commands").draft).toBe("/");
    // The list of commands belongs to the box, not to the conversation.
    expect(shape(read("opencode-commands"))).toEqual([]);
    expect(read("opencode-reply").status).toBe("Build · Demo model Demo · ~/work · 1.3K (4%)");
    expect(read("opencode-busy").status).toContain("esc interrupt");
  });

  it("sets the sidebar apart from the conversation", () => {
    const doc = read("opencode-sidebar");
    expect(shape(doc)[0]).toEqual(["user", "please check it"]);
    expect(doc.side.map(lineText)).toEqual(["Greeting fix", "Context", "1,280 tokens", "4% used", "~/work"]);
  });

  it("offers a permission's buttons, which stand in a row", () => {
    for (const name of ["opencode-permission", "opencode-permission-narrow"] as const) {
      const doc = read(name);
      expect(options(doc)).toEqual([["Allow once", 0], ["Always allow", 1], ["Reject", 2]]);
      expect(doc.menu!.sideways).toBe(true);
      expect(asked(doc)).toEqual([
        "△ Permission required",
        "# $ node --check greet.js && touch checked.txt",
      ]);
      expect(doc.menu!.hint).toContain("enter confirm");
      expect(doc.draft).toBeNull();
    }
  });

  it("shows the change it asks to make", () => {
    expect(asked(read("opencode-edit"))).toEqual([
      "△ Permission required",
      "→ Edit greet.js",
      "# 1 - export function greet(name) {",
      '# 1 + export function greet(name = "friend") {',
      '# 2     return "Hello " + name;',
      "# 3   }",
    ]);
  });

  it("finds the highlighted answer by its colour", () => {
    const doc = read("opencode-question");
    expect(options(doc)).toEqual([["1. SQLite", -1], ["2. Postgres", 0], ["3. Type your own answer", 1]]);
    expect(doc.menu!.options[1]!.detail).toBe("Needs a server, good for many users at once");
    expect(asked(doc)).toEqual(["Questions", "Which database should the app use?"]);
    expect(doc.menu!.nextTab).toBeFalsy();
  });

  it("offers no buttons when the colours do not say which answer is highlighted", () => {
    const buffer = screenBuffer("opencode-question");
    const grey: typeof buffer = {
      ...buffer,
      getLine: (y: number) => {
        const line = buffer.getLine(y);
        return line && {
          ...line,
          getCell: (x) => {
            const cell = line.getCell(x);
            return cell && { ...cell, isFgRGB: () => true, isFgDefault: () => false, getFgColor: () => 0x808080 };
          },
        };
      },
    };
    expect(readDoc(grey, recorded("opencode-question").cols, 400).menu).toBeNull();
  });

  it("goes through several questions, ticks and the last page", () => {
    const ticks = read("opencode-checkboxes");
    expect(options(ticks)?.map(([label]) => label)).toEqual([
      "1. [✓] Tests",
      "2. [ ] Docs",
      "3. [ ] CI",
      "4. [ ] Type your own answer",
    ]);
    expect(ticks.menu!.nextTab).toBe(true);
    const last = read("opencode-submit");
    expect(options(last)).toEqual([["Submit answers", 0]]);
    expect(asked(last)).toContain("Extras: Tests, Docs");
  });

  it("lets an own answer be typed", () => {
    const doc = read("opencode-own-answer");
    expect(doc.menu).toBeNull();
    expect(doc.draft).toBe("");
    expect(shape(doc).at(-1)![1]).toContain("Which database should the app use?");
  });

  it("reads a list lying over the screen, without its headings", () => {
    const doc = read("opencode-dialog");
    expect(options(doc)?.slice(0, 3)).toEqual([["Switch model", 0], ["Open settings", 1], ["Open diff viewer", 2]]);
    expect(asked(doc)).toEqual(["Search commands"]);
    expect(doc.blocks).toEqual([]);
    const models = read("opencode-models");
    expect(options(models)).toHaveLength(11);
    expect(options(models)![0]).toEqual(["Demo model", 0]);
    expect(models.menu!.hint).toBe("connect integration ctrl+a · favorite ctrl+f · esc closes");
  });
});

describe("Codex", () => {
  it("reads messages, replies, tools and a table without borders", () => {
    const blocks = shape(read("codex-inline"));
    expect(blocks[0]![0]).toBe("note");
    expect(blocks).toContainEqual(["user", "please check it"]);
    expect(blocks).toContainEqual(["tool", "Ran node --check greet.js && touch checked.txt"]);
    expect(blocks).toContainEqual(["output", "(no output)"]);
    expect(blocks).toContainEqual(["output", "List ls -la\nRead greet.js"]);
    expect(blocks).toContainEqual(["say", "Here is the comparison:"]);
    expect(blocks.find(([kind]) => kind === "table")![1]!.split("\n")).toHaveLength(5);
    expect(blocks).toContainEqual(["say", "I would start with SQLite."]);
    expect(read("codex-inline").draft).toBe("half typed");
  });

  it("shows what waits in its box, not the hint of an empty one", () => {
    const doc = read("codex-reply");
    expect(doc.draft).toBe("");
    expect(doc.status).toBe("demo default · ~/work · what is wrong with greet · ⚠ 1 warning");
    const typing = read("codex-commands");
    expect(typing.draft).toBe("/");
    expect(JSON.stringify(shape(typing))).not.toContain("/presets");
  });

  it("ignores what is left past the edge after the window got narrower", () => {
    // xterm keeps the longer rows; what is in them is no longer on the screen.
    for (const name of ["codex-pinned", "codex-permission", "opencode-reply", "opencode-edit"] as const) {
      const { cols } = recorded(name);
      const screen = screenBuffer(name);
      const stale = screen.getLine(0)!.getCell(0)!;
      const wider: BufferLike = {
        ...screen,
        getLine: (y: number) => {
          const line = screen.getLine(y);
          const getCell = (x: number) =>
            x < cols ? line?.getCell(x) : { ...stale, getChars: () => "x", isBgDefault: () => true };
          return line && { isWrapped: false, length: cols + 30, getCell };
        },
      };
      expect(shape(readDoc(wider, cols, 400))).toEqual(shape(read(name)));
    }
  });

  it("keeps a reply apart from the message pinned above it", () => {
    const blocks = shape(read("codex-pinned"));
    expect(blocks[0]).toEqual(["user", "what is wrong with greet"]);
    expect(blocks[1]![0]).toBe("say");
  });

  it("asks before running a command, with or without the alternate screen", () => {
    for (const name of ["codex-permission", "codex-inline-permission"] as const) {
      const doc = read(name);
      expect(options(doc)).toEqual([
        ["1. Yes, proceed (y)", 0],
        ["2. Yes, and don't ask again for commands that start with `node --check greet.js` (p)", 1],
        ["3. No, and tell Codex what to do differently (esc)", 2],
      ]);
      expect(asked(doc)).toEqual([
        "Would you like to run the following command?",
        "Environment: local",
        "Reason: Check greet.js for errors",
        "#  $ node --check greet.js && touch checked.txt",
      ]);
      expect(shape(doc)).toContainEqual(["say", "I will run a check."]);
    }
  });

  it("finds where a question starts in a terminal that keeps its colours to itself", () => {
    const buffer = screenBuffer("codex-permission");
    const unpainted: typeof buffer = {
      ...buffer,
      getLine: (y: number) => {
        const line = buffer.getLine(y);
        return line && {
          ...line,
          getCell: (x) => {
            const cell = line.getCell(x);
            return cell && { ...cell, isBgDefault: () => true };
          },
        };
      },
    };
    const doc = readDoc(unpainted, recorded("codex-permission").cols, 400);
    expect(asked(doc)![0]).toBe("Would you like to run the following command?");
    expect(options(doc)).toHaveLength(3);
  });

  it("stays readable while a panel it does not know is open", () => {
    const doc = read("codex-status");
    expect(doc.layout).toBe("agent");
    expect(doc.menu).toBeNull();
    expect(shape(doc).at(-1)![1]).toContain("Context window:");
  });
});
