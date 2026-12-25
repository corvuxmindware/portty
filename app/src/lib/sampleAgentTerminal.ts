// A stand-in for a coding agent that shares the computer's terminal, so taps and
// messages on the phone do something without a computer.
//
// Used by the built-in demo (lib/demoHost.ts) and by the design workbench
// (preview-phone.tsx). It only draws text: there is no agent, and nothing runs.

/** Width the sample program draws for, like a real laptop window. */
export const SAMPLE_AGENT_COLS = 96;
export const SAMPLE_AGENT_ROWS = 40;

const RULE = "─".repeat(SAMPLE_AGENT_COLS);
const DASHES = "╌".repeat(SAMPLE_AGENT_COLS);
export const SAMPLE_AGENT_DOT = "\u001b[38;2;78;186;101m⏺\u001b[0m";
/** Bounds the conversation a long demo can build up. */
const MAX_SAID = 200;
const MAX_DRAFT = 400;

export interface SampleAgentScript {
  /** What is on screen before the person does anything. */
  conversation: string[];
  /** The command the agent asks about. */
  command: string;
  /** One line that says what the command is for. */
  purpose: string;
  options: string[];
  /** Which option means no. */
  rejectOption: number;
  /** Added to the conversation after yes, and after no. */
  allowed: string[];
  rejected: string[];
  /** The last lines when nothing is being asked. */
  done: string[];
  /** What the program says under its input box. */
  footer: string;
}

export class SampleAgentTerminal {
  asking: boolean;
  private selected = 0;
  private draft: string;
  private said: string[] = [];

  constructor(
    private readonly script: SampleAgentScript,
    start: { asking: boolean; draft?: string },
  ) {
    this.asking = start.asking;
    this.draft = start.draft ?? "";
  }

  /** The whole screen, drawn the way such programs draw: window-wide rules, lines
   *  broken at the computer's width, colour for changed lines. */
  screen(): string {
    const { script } = this;
    const tail = this.asking
      ? [
          `${SAMPLE_AGENT_DOT} \u001b[1mBash\u001b[0m(${script.command})`,
          "  ⎿  Waiting…",
          "",
          RULE,
          " \u001b[1mBash command\u001b[0m",
          ` ${script.purpose}`,
          DASHES,
          ` ${script.command}`,
          DASHES,
          " Do you want to proceed?",
          ...script.options.map((label, i) => ` ${i === this.selected ? "❯" : " "} ${label}`),
          "",
          " esc to cancel",
        ]
      : [...script.done, "", RULE, `❯ ${this.draft}`, RULE, script.footer];
    // Agents hide the cursor while they run.
    return `\u001b[?25l\u001b[H\u001b[2J\u001b[3J${[
      ...script.conversation,
      ...this.said,
      ...tail,
    ].join("\r\n")}`;
  }

  /** Arrows and Enter answer the question; a message makes it ask again. */
  input(keys: string): void {
    if (this.asking) {
      const moved = keys.split("\u001b[B").length - keys.split("\u001b[A").length;
      this.selected = Math.min(
        this.script.options.length - 1,
        Math.max(0, this.selected + moved),
      );
      if (keys.endsWith("\r")) {
        this.asking = false;
        this.say(
          this.selected === this.script.rejectOption ? this.script.rejected : this.script.allowed,
        );
      }
      return;
    }
    const typed = keys.replace(/\u001b\[20[01]~|[\r\n]/gu, "");
    this.draft = (this.draft + typed).slice(0, MAX_DRAFT);
    if (keys.endsWith("\r") && this.draft.trim()) {
      this.say([`❯ ${this.draft.trim()}`]);
      this.draft = "";
      this.selected = 0;
      this.asking = true;
    }
  }

  private say(lines: string[]): void {
    this.said = [...this.said, ...lines, ""].slice(-MAX_SAID);
  }
}
