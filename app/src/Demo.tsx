import "./Demo.css";

/**
 * The two pieces of screen the built-in demo adds (lib/demoHost.ts holds the
 * demo itself). Everything else a person sees in it is the real app.
 */

/** The way in, for someone who has no computer to pair with right now. */
export function DemoOffer(props: { disabled: boolean; onStart: () => void }) {
  return (
    <div class="portty-demo-offer">
      <button
        type="button"
        class="portty-add-host-btn"
        disabled={props.disabled}
        onClick={() => props.onStart()}
      >
        Try the demo
      </button>
      <p class="portty-demo-offer-note">No computer needed. It shows sample data only.</p>
    </div>
  );
}

/** Stays on top of every screen while the demo is on, with the way out. */
export function DemoStrip(props: { onLeave: () => void }) {
  return (
    <div class="portty-demo-strip" role="status">
      <span class="portty-demo-strip-text">
        <strong>Demo</strong> Sample data. Nothing really runs.
      </span>
      <button type="button" class="portty-demo-strip-leave" onClick={() => props.onLeave()}>
        Leave demo
      </button>
    </div>
  );
}
