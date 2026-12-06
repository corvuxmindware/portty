import { describe, expect, it } from "vitest";
import { SessionDrafts } from "./sessionDrafts";

describe("session drafts", () => {
  it("restores only the exact host, session, and input surface", () => {
    const drafts = new SessionDrafts();
    drafts.forSession("host-a", 1, "terminal").write("echo unsent");
    expect(drafts.forSession("host-a", 1, "terminal").read()).toBe("echo unsent");
    for (const slot of [drafts.forSession("host-b", 1, "terminal"), drafts.forSession("host-a", 2, "terminal"), drafts.forSession("host-a", 1, "agent")]) {
      expect(slot.read()).toBe("");
    }
  });

  it("bounds retained text without truncating commands", () => {
    const drafts = new SessionDrafts(2, 10);
    drafts.forSession("a", 1, "terminal").write("12345");
    drafts.forSession("a", 2, "terminal").write("67890");
    drafts.forSession("a", 3, "terminal").write("abcdef");
    expect(drafts.forSession("a", 1, "terminal").read()).toBe("");
    expect(drafts.forSession("a", 2, "terminal").read()).toBe("");
    expect(drafts.forSession("a", 3, "terminal").read()).toBe("abcdef");
    drafts.forSession("a", 4, "terminal").write("too-long-to-retain");
    expect(drafts.forSession("a", 4, "terminal").read()).toBe("");
  });

  it("forgets drafts on send and across connection boundaries", () => {
    const drafts = new SessionDrafts();
    const slot = drafts.forSession("a", 1, "agent");
    slot.write("unsent");
    slot.write("");
    expect(slot.read()).toBe("");
    slot.write("another draft");
    drafts.clear();
    expect(slot.read()).toBe("");
    slot.write("late input from the previous connection");
    expect(drafts.forSession("a", 1, "agent").read()).toBe("");
    drafts.forSession("unpaired", 1, "terminal").write("wrong destination");
    expect(drafts.forSession("unpaired", 1, "terminal").read()).toBe("");
  });
});
