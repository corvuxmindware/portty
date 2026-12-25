import { describe, expect, it } from "vitest";
import { MENU_ECHO_MS, MENU_SETTLE_MS, MenuGuard } from "./menuGuard";
import type { ReaderMenu } from "./readerDoc";

const menu = (question: string, selected = 0): ReaderMenu => ({
  lines: [],
  options: ["Yes", "Always", "No"].map((label, i) => ({
    label,
    detail: "",
    selected: i === selected,
    steps: i - selected,
  })),
  hint: "",
  question,
});
const settled = (m: ReaderMenu) => {
  const guard = new MenuGuard();
  guard.observe(m, 0);
  return guard;
};
const LATER = MENU_SETTLE_MS;

describe("MenuGuard", () => {
  it("allows a tap on a question that has been readable for a moment", () => {
    expect(settled(menu("a")).check(menu("a"), menu("a"), LATER)).toBe("ok");
  });

  it("refuses while the question is still new", () => {
    expect(settled(menu("a")).check(menu("a"), menu("a"), LATER - 1)).toBe("settling");
  });

  it("refuses when the laptop already answered", () => {
    expect(settled(menu("a")).check(menu("a"), null, LATER)).toBe("gone");
  });

  it("refuses when another question took its place", () => {
    const guard = settled(menu("a"));
    expect(guard.check(menu("a"), menu("b"), LATER)).toBe("changed");
    guard.observe(menu("b"), LATER);
    expect(guard.check(menu("a"), menu("b"), LATER * 9)).toBe("changed");
    // The new one starts its own settle time.
    expect(guard.check(menu("b"), menu("b"), LATER + 1)).toBe("settling");
  });

  it("refuses when the highlight is not where the button says", () => {
    const guard = settled(menu("a", 0));
    guard.observe(menu("a", 1), LATER);
    expect(guard.check(menu("a", 0), menu("a", 1), LATER * 2)).toBe("changed");
  });

  it("waits for a moved highlight to come back from the laptop", () => {
    const guard = settled(menu("a", 0));
    guard.moved(LATER);
    expect(guard.check(menu("a", 0), menu("a", 0), LATER + 10)).toBe("waiting");
    guard.observe(menu("a", 2), LATER + 50);
    expect(guard.check(menu("a", 2), menu("a", 2), LATER + 51)).toBe("ok");
  });

  it("sends Enter once, however fast it is tapped", () => {
    const guard = settled(menu("a"));
    guard.confirmed(LATER);
    // Re-reads of the unanswered screen do not lift it...
    guard.observe(menu("a"), LATER + 20);
    guard.observe(menu("a", 1), LATER + 30);
    expect(guard.check(menu("a", 1), menu("a", 1), LATER + 40)).toBe("waiting");
    // ...and the next question has to settle first.
    guard.observe(menu("b"), LATER + 100);
    expect(guard.check(menu("b"), menu("b"), LATER + 110)).toBe("settling");
  });

  it("stays quiet when a double tap lands after the phone's own answer", () => {
    const guard = settled(menu("a"));
    guard.confirmed(LATER);
    guard.observe(null, LATER + 100);
    expect(guard.check(menu("a"), null, LATER + 110)).toBe("waiting");
    guard.observe(menu("b"), LATER + 120);
    expect(guard.check(menu("a"), menu("b"), LATER + 130)).toBe("waiting");
    expect(guard.check(menu("a"), null, LATER + MENU_ECHO_MS)).toBe("gone");
  });

  it("lets the person try again if the tap never landed", () => {
    const guard = settled(menu("a"));
    guard.confirmed(LATER);
    expect(guard.check(menu("a"), menu("a"), LATER + MENU_ECHO_MS)).toBe("ok");
  });
});
