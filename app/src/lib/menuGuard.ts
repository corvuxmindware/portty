import type { ReaderMenu } from "./readerDoc";

/** A question must have been on the phone this long before it can be answered:
 *  a tap already on its way to the old screen must not answer a new question. */
export const MENU_SETTLE_MS = 600;
/** After a tap, wait this long for the laptop's screen to show it. */
export const MENU_ECHO_MS = 2500;

export type MenuVerdict = "ok" | "gone" | "changed" | "settling" | "waiting";

/**
 * Decides whether a tap on a question in Text mode may send keys.
 *
 * The menu belongs to the program on the laptop; the phone only presses arrows
 * and Enter. Those keys act on whatever is on the laptop WHEN THEY ARRIVE, so
 * they are sent only while the phone is sure what that is: the question on
 * screen is the one the tap was aimed at, it has been there long enough to have
 * been read, and the previous tap has visibly landed.
 *
 * One gap cannot be closed from here: if the laptop answers in the instant the
 * phone's key is in flight, that key reaches the next screen. The settle time
 * bounds how often that can matter; it does not remove it.
 */
export class MenuGuard {
  private question: string | null = null;
  private selected = -1;
  private since = 0;
  /** Waiting for the laptop to show the last tap: when it was sent, and whether
   *  a moved highlight is enough or the question itself must go away. */
  private pending: { at: number; until: "highlight" | "question" } | null = null;
  /** The question this phone last confirmed: a double tap is not news. */
  private answered: { question: string; at: number } | null = null;

  /** Call with every fresh read of the screen. */
  observe(menu: ReaderMenu | null, now: number): void {
    const question = menu?.question ?? null;
    const selected = menu ? menu.options.findIndex((option) => option.selected) : -1;
    if (question !== this.question) {
      this.question = question;
      this.since = now;
      this.pending = null;
    } else if (selected !== this.selected && this.pending?.until === "highlight") {
      this.pending = null;
    }
    this.selected = selected;
  }

  /** May a tap aimed at `shown` act on `live`, the screen as just re-read? */
  check(shown: ReaderMenu, live: ReaderMenu | null, now: number): MenuVerdict {
    const mine = this.answered;
    if (mine && live?.question !== shown.question && shown.question === mine.question && now - mine.at < MENU_ECHO_MS) {
      return "waiting";
    }
    if (!live) return "gone";
    if (live.question !== shown.question || live.question !== this.question) return "changed";
    const index = (menu: ReaderMenu) => menu.options.findIndex((option) => option.selected);
    if (this.pending && now - this.pending.at < MENU_ECHO_MS) return "waiting";
    // The highlight moved since this was drawn (someone at the laptop, or an
    // earlier tap): the button's label no longer says what Enter would do.
    if (index(live) !== index(shown)) return "changed";
    if (now - this.since < MENU_SETTLE_MS) return "settling";
    return "ok";
  }

  /** Arrow keys were sent; hold further taps until the highlight moves. */
  moved(now: number): void {
    this.pending = { at: now, until: "highlight" };
  }

  /** Enter was sent; hold further taps until the question goes away. */
  confirmed(now: number): void {
    if (this.question !== null) this.answered = { question: this.question, at: now };
    this.pending = { at: now, until: "question" };
  }
}
