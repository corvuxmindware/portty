// Where an action happens: the computer's name, in plain words.
//
// The phone app never runs a shell, an agent, or a command. Everything it shows
// runs on the paired computer, and an approval card is exactly the moment a
// person (or an App Review tester) has to know that. These helpers put the
// computer's name next to the action instead of leaving it implied.

import type { PermissionCategory } from "./portty";
import { safeLine } from "./safeText";

/** Said when no name is known (a host that never announced one). */
export const UNNAMED_COMPUTER = "your computer";

/** The name to show for a saved host: the nickname, else the announced hostname.
 *  The host chose it, so it is cleaned like any other text the phone did not write. */
export function computerLabel(
  host: { name: string | null; announced_name: string | null } | null | undefined,
): string {
  const named = safeLine(host?.name ?? host?.announced_name ?? "");
  return named === "" ? UNNAMED_COMPUTER : named;
}

/** What an approval card is about to let the agent do - always on the computer. */
const PERMISSION_ACTION: Record<PermissionCategory, string> = {
  execute: "run a command",
  read: "read files",
  write: "change files",
  destructive: "delete files",
  network: "use the network",
  unknown: "use a tool",
};

/**
 * One line for the top of an approval card: what is asking, to do what, and
 * where. The agent runs on the computer, so the computer is named as its home.
 */
export function permissionPlace(category: PermissionCategory, computer: string): string {
  return `The coding agent on ${computer} wants to ${PERMISSION_ACTION[category]}.`;
}
