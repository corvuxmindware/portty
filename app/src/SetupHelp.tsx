import { Icon } from "./Icon";
import "./SetupHelp.css";

/**
 * Home's first-run card: what Portty is, and how to pair.
 *
 * App.tsx shows it in place of the plain empty state once the saved hosts have
 * been read and there are none. That is the moment a new user - or an App Review
 * tester - opens the app with no idea that it needs a program on their computer.
 *
 * The card says where everything runs (on the computer, never on this device)
 * and points to the setup guide for the install itself. It deliberately shows no
 * install commands and no Copy button: this app only displays and controls a
 * session that runs elsewhere, and a screen of commands to run reads as the app
 * installing something. The guide, in the system browser, owns those. The pairing
 * steps say what the pair screen's hint says, so the two screens never disagree.
 */
export function SetupHelp(props: {
  /** Opens the setup guide in the system browser. */
  onOpenGuide: () => void;
}) {
  return (
    <section class="portty-setup" aria-labelledby="portty-setup-title">
      <div class="portty-empty-glyph portty-setup-glyph" aria-hidden="true">
        &gt;_
      </div>
      <div class="portty-card portty-setup-card">
        <h2 id="portty-setup-title" class="portty-setup-title">
          Set up Portty on your computer
        </h2>
        <p class="portty-setup-text">
          Portty is a remote for a computer you own. Your terminals and coding agents run on
          that computer. This app only shows them and sends what you type and tap.
        </p>
        <ol class="portty-setup-steps">
          <li>Set up Portty on your computer. The setup guide has the steps.</li>
          <li>On your computer, show the pairing QR code.</li>
          <li>Tap “Connect to a host” below and scan that QR code.</li>
          <li>Check that both screens show the same code, then confirm on your computer.</li>
        </ol>
        <button
          type="button"
          class="portty-btn-ghost portty-btn-with-icon portty-setup-guide"
          onClick={() => props.onOpenGuide()}
        >
          <Icon name="external-link" />
          Open the setup guide
        </button>
      </div>
    </section>
  );
}
