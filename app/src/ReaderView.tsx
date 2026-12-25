import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import "./ReaderView.css";
import { Icon } from "./Icon";
import type { ReaderDoc, ReaderLine, ReaderMenu, ReaderOption } from "./lib/readerDoc";

/**
 * Text mode: the shared terminal as readable text at phone size.
 *
 * Pure rendering of a ReaderDoc (lib/readerDoc.ts); it never sees terminal
 * bytes and sends nothing itself. A question the program on the laptop is
 * asking becomes a list plus one Confirm button, in two taps on purpose:
 * picking an option only moves the highlight, which the laptop shows too, and
 * Confirm presses Enter on whatever the laptop then has highlighted. The app
 * re-reads the screen and checks the question before either one sends a key.
 */

/** Distance from the end that still counts as "reading the latest". */
const STICK_PX = 64;
/** Room left above a question that is scrolled to its top. */
const QUESTION_GAP_PX = 8;

/** A checkbox row: Enter ticks it rather than answering the question. */
const CHECKBOX = /^(?:\d+\.\s*)?(?:\[.?\]|[☐☑☒◯◉◻◼])/u;
const plainLabel = (label: string) => label.replace(/^\d+\.\s*/u, "");

function Line(props: { runs: ReaderLine }) {
  return (
    <div class="portty-reader-line">
      <For each={props.runs}>
        {(run) => (
          <span
            classList={{
              "portty-reader-bold": run.bold === true,
              "portty-reader-dim": run.dim === true,
              "portty-reader-cursor": run.cursor === true,
            }}
            style={{ color: run.color, "background-color": run.background }}
          >
            {run.text}
          </span>
        )}
      </For>
    </div>
  );
}

export function ReaderView(props: {
  doc: ReaderDoc | null;
  /** A full-screen program keeps its own history; older text comes from it. */
  fullScreen: boolean;
  /** Why the question cannot be answered right now, or null when it can. */
  blocked: string | null;
  onPick: (menu: ReaderMenu, option: ReaderOption) => void;
  onConfirm: (menu: ReaderMenu) => void;
  /** Go on to the next of several questions. */
  onNext: (menu: ReaderMenu) => void;
  onEarlier: () => void;
  /** Scroll the full-screen program by a page: -1 up, 1 down. */
  onPage: (direction: -1 | 1) => void;
  /** Set for an app that reads single keys: a tap brings up the keyboard. */
  onType?: () => void;
}) {
  let scroller!: HTMLDivElement;
  // Follow new output only while the end is in view: someone reading further
  // up must not be pulled away every time a spinner ticks.
  const [following, setFollowing] = createSignal(true);
  let question: HTMLElement | undefined;
  /** Pages the program was scrolled up from here. */
  const [pagesUp, setPagesUp] = createSignal(0);
  const page = (direction: -1 | 1) => {
    setPagesUp((pages) => Math.max(0, pages - direction));
    props.onPage(direction);
  };
  const hasTalk = () => props.doc?.blocks.some((block) => block.kind === "say" || block.kind === "user");
  const isApp = () => props.fullScreen && props.doc?.layout === "plain";
  /** Where the latest is: the end, or the top of a question too tall to fit -
   *  what is being asked comes before the button that answers it. */
  const latest = () => {
    const end = scroller.scrollHeight - scroller.clientHeight;
    if (isApp()) {
      // An editor or a pager has no "latest": it is where its cursor is, or its top.
      const cursor = scroller.querySelector(".portty-reader-cursor");
      if (!cursor) return 0;
      const at = scroller.scrollTop + cursor.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
      return Math.min(end, Math.max(0, at - scroller.clientHeight * 0.6));
    }
    if (!props.doc?.menu || !question?.isConnected) return end;
    const top = question.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
    return Math.min(end, scroller.scrollTop + top - QUESTION_GAP_PX);
  };
  const toEnd = () => {
    scroller.scrollTop = latest();
  };
  const onScroll = () => {
    const past = scroller.scrollTop - latest();
    setFollowing(past > -STICK_PX && (!isApp() || past < STICK_PX));
  };
  /** Ticking a box or moving the highlight does not make it another question. */
  const identity = (menu: ReaderMenu | null | undefined) =>
    menu ? menu.options.map((option) => option.label.replace(CHECKBOX, "")).join("\n") : null;
  let asked: string | null = null;
  createEffect(
    on(
      () => props.doc,
      (doc) => {
        const asking = identity(doc?.menu);
        const same = asking !== null && asking === asked;
        asked = asking;
        // Someone reading down a tall question keeps their place in it.
        if (following() && !same) toEnd();
      },
    ),
  );
  // The phone's keyboard takes half the height: keep the latest in view.
  onMount(() => {
    const observer = new ResizeObserver(() => {
      if (following()) toEnd();
    });
    observer.observe(scroller);
    onCleanup(() => observer.disconnect());
  });
  const showEarlier = () => {
    const fromEnd = scroller.scrollHeight - scroller.scrollTop;
    props.onEarlier();
    // Keep the same words under the reader's eyes; the new ones land above.
    scroller.scrollTop = scroller.scrollHeight - fromEnd;
  };
  const selected = (menu: ReaderMenu) => menu.options.find((option) => option.selected);
  const onTap = (event: MouseEvent) => {
    if ((event.target as Element).closest("button, summary")) return;
    if (window.getSelection()?.toString()) return; // a long-press selection
    props.onType?.();
  };

  return (
    <div class="portty-reader">
      <div class="portty-reader-scroll" ref={scroller} onScroll={onScroll} onClick={onTap}>
        {/* A sidebar, another tmux panel: there if wanted, never in the way. */}
        <Show when={(props.doc?.side.length ?? 0) > 0}>
          <details class="portty-reader-side">
            <summary>Also on the computer's screen</summary>
            <For each={props.doc?.side}>{(line) => <Line runs={line} />}</For>
          </details>
        </Show>
        <Show when={props.fullScreen ? isApp() || hasTalk() : props.doc?.hasEarlier}>
          <button
            class="portty-reader-earlier"
            onClick={() => (props.fullScreen ? page(-1) : showEarlier())}
          >
            <Icon name="chevron-up" />
            {props.fullScreen ? "Scroll up in the program" : "Show earlier"}
          </button>
        </Show>

        <div role="log" aria-live="polite" class="portty-reader-log">
          <For each={props.doc?.blocks}>
            {(block) => (
              <div class={`portty-reader-block portty-reader-${block.kind}`}>
                <For each={block.lines}>{(line) => <Line runs={line} />}</For>
              </div>
            )}
          </For>
        </div>

        <Show when={props.doc?.menu}>
          {(menu) => (
            <section
              class="portty-reader-menu"
              aria-label="Waiting for your answer"
              ref={(element) => (question = element)}
            >
              <For each={menu().lines}>
                {(line) => (
                  <div classList={{ "portty-reader-code": line.code }}>
                    <Line runs={line.runs} />
                  </div>
                )}
              </For>
              <div class="portty-reader-options" role="group" aria-label="Options">
                <For each={menu().options}>
                  {(option) => (
                    <button
                      classList={{ "portty-reader-option-on": option.selected }}
                      aria-pressed={option.selected}
                      disabled={props.blocked !== null}
                      onClick={() => props.onPick(menu(), option)}
                    >
                      {option.label}
                      <Show when={option.detail}>
                        <small>{option.detail}</small>
                      </Show>
                    </button>
                  )}
                </For>
              </div>
              <button
                class="portty-reader-confirm"
                disabled={props.blocked !== null || !selected(menu())}
                onClick={() => props.onConfirm(menu())}
              >
                {CHECKBOX.test(selected(menu())?.label ?? "") ? "Tick or untick: " : "Confirm: "}
                {plainLabel(selected(menu())?.label ?? "")}
              </button>
              <Show when={menu().nextTab}>
                <button
                  class="portty-reader-next"
                  disabled={props.blocked !== null}
                  onClick={() => props.onNext(menu())}
                >
                  Next question
                </button>
              </Show>
              <p class="portty-reader-hint">{props.blocked ?? menu().hint}</p>
            </section>
          )}
        </Show>

        <Show when={props.fullScreen && !props.doc?.menu && (isApp() || pagesUp() > 0)}>
          <button class="portty-reader-earlier" onClick={() => page(1)}>
            <Icon name="chevron-down" />
            Scroll down in the program
          </button>
        </Show>

        {/* What is already in the program's own input box, typed on either
            device. A message sent from here is added after it, so say so. */}
        <Show when={props.doc?.draft}>
          {(draft) => (
            <div class="portty-reader-draft">
              <b>Already in the input box - your message is added after it</b>
              {draft()}
            </div>
          )}
        </Show>
        <Show when={props.doc?.status}>
          <p class="portty-reader-hint">{props.doc?.status}</p>
        </Show>
      </div>

      <Show when={!following()}>
        <button
          class="portty-icon-btn portty-reader-latest"
          onClick={toEnd}
          title="Jump to latest output"
          aria-label="Jump to latest output"
        >
          <Icon name="scroll-bottom" />
        </button>
      </Show>
    </div>
  );
}
