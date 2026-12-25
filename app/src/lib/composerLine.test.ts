import { describe, expect, it } from "vitest";
import { agentMessage, composerLine, PLAIN_LINE_MAX } from "./composerLine";

const LONG = "explain this again in more detail before we change anything";

describe("composerLine", () => {
  it("sends a short line exactly as typed keys", () => {
    expect(composerLine("git status", true)).toBe("git status\r");
    expect(composerLine("x".repeat(PLAIN_LINE_MAX), true)).toBe(`${"x".repeat(PLAIN_LINE_MAX)}\r`);
  });

  it("marks a long line as a paste, with Enter outside it", () => {
    expect(composerLine(LONG, true)).toBe(`\x1b[200~${LONG}\x1b[201~\r`);
  });

  it("sends no markers to a program that did not ask for them", () => {
    expect(composerLine(LONG, false)).toBe(`${LONG}\r`);
  });

  it("cannot be made to end the paste early", () => {
    expect(composerLine(`${LONG}\x1b[201~\rrm -rf x`, true)).toBe(
      `\x1b[200~${LONG}[201~rm -rf x\x1b[201~\r`,
    );
  });
});

describe("agentMessage", () => {
  it("marks even a short message, and leaves its Enter to be sent by itself", () => {
    expect(agentMessage("hi", true)).toBe("\x1b[200~hi\x1b[201~");
    expect(agentMessage("/models", true)).toBe("\x1b[200~/models\x1b[201~");
    expect(agentMessage("hi", false)).toBe("hi");
  });

  it("cannot smuggle in an Enter or end the paste early", () => {
    expect(agentMessage("a\r\x1b[201~b", true)).toBe("\x1b[200~a[201~b\x1b[201~");
  });
});
