import { describe, expect, it } from "vitest";
import { computerLabel, permissionPlace, UNNAMED_COMPUTER } from "./computerName";
import type { PermissionCategory } from "./portty";

describe("computerLabel", () => {
  it("prefers the nickname, then the announced hostname", () => {
    expect(computerLabel({ name: "Desk Mac", announced_name: "Manis-MacBook" })).toBe("Desk Mac");
    expect(computerLabel({ name: null, announced_name: "Manis-MacBook" })).toBe("Manis-MacBook");
  });

  it("falls back to plain words when the host never announced a name", () => {
    expect(computerLabel({ name: null, announced_name: null })).toBe(UNNAMED_COMPUTER);
    expect(computerLabel(undefined)).toBe(UNNAMED_COMPUTER);
    expect(computerLabel(null)).toBe(UNNAMED_COMPUTER);
    expect(computerLabel({ name: "  ", announced_name: null })).toBe(UNNAMED_COMPUTER);
  });

  // The host picked this text, so it is cleaned like agent text: a bidi override
  // or a newline must not change what the card says or push the rest out of view.
  it("cleans a name the host chose", () => {
    expect(computerLabel({ name: "Mac‮\nbook​", announced_name: null })).toBe("Mac book");
  });
});

describe("permissionPlace", () => {
  it("names the computer and the action for every category", () => {
    const expected: Record<PermissionCategory, string> = {
      execute: "The coding agent on Desk Mac wants to run a command.",
      read: "The coding agent on Desk Mac wants to read files.",
      write: "The coding agent on Desk Mac wants to change files.",
      destructive: "The coding agent on Desk Mac wants to delete files.",
      network: "The coding agent on Desk Mac wants to use the network.",
      unknown: "The coding agent on Desk Mac wants to use a tool.",
    };
    for (const [category, line] of Object.entries(expected)) {
      expect(permissionPlace(category as PermissionCategory, "Desk Mac")).toBe(line);
    }
  });

  it("still reads naturally with the fallback name", () => {
    expect(permissionPlace("execute", UNNAMED_COMPUTER)).toBe(
      "The coding agent on your computer wants to run a command.",
    );
  });
});
