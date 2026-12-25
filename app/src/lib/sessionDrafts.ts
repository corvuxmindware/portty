/** Drafts stay in memory and belong to one host, session, and input surface. */
export class SessionDrafts {
  private entries = new Map<string, string>();
  private epoch = 0;
  constructor(private readonly maxEntries = 32, private readonly maxCharacters = 262_144) {}

  forSession(host: string, session: number, kind: "terminal" | "agent") {
    const key = JSON.stringify([host, session, kind]);
    const epoch = this.epoch;
    return {
      read: () => epoch === this.epoch ? this.entries.get(key) ?? "" : "",
      write: (text: string) => {
        if (epoch !== this.epoch) return;
        this.entries.delete(key);
        // Never truncate a command or persist it to disk. Oversized drafts are
        // still editable, but are not retained when the screen is left.
        if (!text || host === "unpaired" || text.length > this.maxCharacters) return;
        this.entries.set(key, text);
        let characters = [...this.entries.values()].reduce((total, value) => total + value.length, 0);
        while (this.entries.size > this.maxEntries || characters > this.maxCharacters) {
          const oldest = this.entries.keys().next().value;
          if (oldest === undefined) break;
          characters -= this.entries.get(oldest)!.length;
          this.entries.delete(oldest);
        }
      },
    };
  }

  clear() { this.epoch += 1; this.entries.clear(); }
}

export type SessionDraft = ReturnType<SessionDrafts["forSession"]>;
