/**
 * What the composer's Send puts on the wire.
 *
 * A line and its Enter used to go out as plain keystrokes. That works for a
 * shell, but a program that watches for pastes (Claude Code) sees many
 * characters arrive at once and treats the lot as PASTED text - including the
 * Enter, which becomes a line break. The message then sat unsent in the input
 * box, and the next one was added below it. Measured with Claude Code 2.1.354:
 * 30 characters were sent, 60 and more were not.
 *
 * Programs that care ask for bracketed paste (`CSI ? 2004 h`). When one has,
 * mark the text as a paste explicitly; the Enter after the closing marker is
 * then unmistakably a key press. Short lines are left as they always were.
 */
const PASTE_START = "\x1b[200~";
const PASTE_END = "\x1b[201~";
/** Comfortably below the shortest line seen to be taken for a paste. */
export const PLAIN_LINE_MAX = 24;

export function composerLine(line: string, bracketedPaste: boolean): string {
  if (!bracketedPaste || line.length <= PLAIN_LINE_MAX) return `${line}\r`;
  // A control character inside the markers could end the paste early.
  return `${PASTE_START}${line.replace(/[\u0000-\u001f\u007f-\u009f]/gu, "")}${PASTE_END}\r`;
}

/** Between a message and its Enter, for an agent's input box. */
export const ENTER_DELAY_MS = 150;

/**
 * A message for an agent's own input box, without its Enter.
 *
 * Codex 0.179 takes even two characters that arrive together with an Enter for a
 * paste, so there the text is always marked as one. And Codex and OpenCode 2.6
 * both open a list while a `/command` is typed; an Enter that arrives with the
 * text is too early for it and is lost. So the Enter follows ENTER_DELAY_MS
 * later, by itself. Measured with both, and with Claude Code.
 */
export function agentMessage(line: string, bracketedPaste: boolean): string {
  const text = line.replace(/[\u0000-\u001f\u007f-\u009f]/gu, "");
  return bracketedPaste ? `${PASTE_START}${text}${PASTE_END}` : text;
}
