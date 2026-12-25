import type { Terminal } from "@xterm/xterm";
import { readDoc, reuseBlocks, type ReaderDoc } from "./readerDoc";

/** Scrollback the reader keeps. Smaller than the visible terminal's: at 160
 *  columns this is about 4 MB, and the full history stays in Fit / 1:1. */
export const READER_SCROLLBACK = 2000;
/** Rows read at first, and added by each "Show earlier". Reading is bounded so a
 *  spinner redrawing ten times a second does not re-read thousands of rows. */
export const READER_PAGE_ROWS = 400;
/** At most one re-read per this long while output streams. */
const READ_INTERVAL_MS = 90;

type ReaderXterm = Pick<
  Terminal,
  "write" | "resize" | "onWriteParsed" | "dispose" | "cols" | "rows" | "buffer" | "parser"
>;

/**
 * A second, off-screen xterm that always runs at the LAPTOP's grid.
 *
 * The visible terminal cannot serve Text mode: in Fit it runs at phone width,
 * where a program that redraws with cursor math (Claude Code, any Ink app)
 * lands on the wrong rows, and text wrapped at one width cannot be un-wrapped
 * at another afterwards. This one gets the same bytes, is never drawn, and has
 * no `onData` listener, so it can never answer a terminal query or otherwise
 * send anything to the host.
 */
export class ReaderTerminal {
  private rowsWanted = READER_PAGE_ROWS;
  private last: ReaderDoc | null = null;
  private timer: ReturnType<typeof setTimeout> | undefined;
  /** xterm does not tell; an agent hides the cursor and gives it back on exit. */
  private cursorHidden = false;

  constructor(
    private readonly term: ReaderXterm,
    /** The screen changed and has been quiet or streaming for a moment. */
    private readonly onChange: () => void,
  ) {
    const watchCursor = (final: "h" | "l") =>
      term.parser.registerCsiHandler({ prefix: "?", final }, (params) => {
        if (params.includes(25)) this.cursorHidden = final === "l";
        return false; // xterm still handles it
      });
    watchCursor("h");
    watchCursor("l");
    term.parser.registerEscHandler({ final: "c" }, () => {
      this.cursorHidden = false;
      return false;
    });
    term.onWriteParsed(() => {
      if (this.timer !== undefined) return;
      this.timer = setTimeout(() => {
        this.timer = undefined;
        this.onChange();
      }, READ_INTERVAL_MS);
    });
  }

  write(data: Uint8Array): void {
    this.term.write(data);
  }

  /** Queued behind earlier output, so bytes meant for the old size (or the old
   *  session) are never laid out in the new one. */
  resize(cols: number, rows: number): void {
    this.term.write("", () => {
      if (this.term.cols !== cols || this.term.rows !== rows) this.term.resize(cols, rows);
    });
  }

  /** Forget everything: another session, or a fresh snapshot follows. */
  reset(): void {
    this.rowsWanted = READER_PAGE_ROWS;
    this.last = null;
    this.term.write("\x1bc"); // RIS, in order with the bytes around it
  }

  showEarlier(): void {
    this.rowsWanted += READER_PAGE_ROWS;
  }

  /** Read the screen as it is NOW. */
  read(): ReaderDoc {
    this.last = reuseBlocks(
      this.last,
      readDoc(this.term.buffer.active, this.term.cols, this.rowsWanted, this.cursorHidden),
    );
    return this.last;
  }

  /** Only the visible screen - enough to tell whether an agent is on it. */
  glance(): ReaderDoc {
    return readDoc(this.term.buffer.active, this.term.cols, this.term.rows, this.cursorHidden);
  }

  dispose(): void {
    clearTimeout(this.timer);
    this.term.dispose();
  }
}
