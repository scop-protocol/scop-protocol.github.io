# SCOP Protocol Showcase (`scop-protocol.github.io`)

Official zero-backend, zero-tracker static showcase website for **SCOP (Sovereign Capability & Session Handshake Protocol)** — an open, decentralized Draft Standard (`v1.0`) specified in [`scop-protocol/scop-spec`](https://github.com/scop-protocol/scop-spec).

## Highlights

- **Zero External Runtime Dependencies:** Pure semantic HTML5, Vanilla CSS, and Vanilla JavaScript—no external CDNs, font trackers, analytics scripts, or third-party runtime libraries.
- **Deterministic Five-Stage SCOP v1.0 Handshake Simulator:** Evaluates all `48` combinations of `Caller Tier × Principal Mode × Device Context` according to [`SPEC.md` §3.1](https://github.com/scop-protocol/scop-spec/blob/main/SPEC.md) and [`schemas/access-response.schema.json`](https://github.com/scop-protocol/scop-spec/blob/main/schemas/access-response.schema.json), including:
  - Fail-closed automotive motion safety interlocks (`webrtc-video` suppressed while driving even for `InnerCircle`);
  - Server-side borrowed-device tier & category suppression (`guestDevicePolicy.suppressedTiers` downgrading `InnerCircle -> Unknown` on `ephemeral_guest` sessions, plus `DELETE <guest_session_uri>` teardown hypermedia);
  - Anti-stalking privacy redaction (`active_mode`, `device_context`, `renegotiate_uri`, and `guest_session_uri` omitted when `matched_tier == "Unknown"`);
  - Capability-Bound Hypermedia (`renegotiate_uri`, `guest_session_uri`, `authz_info_uri`) paired with RFC 8288 `Link` headers; and
  - Terminal RFC 9457 `application/problem+json` `403 policy_denied` responses for `Business` and `Unknown` callers during `EmergencyOnly` mode.
- **Accessible & Responsive:** Keyboard-navigable WAI-ARIA tabs, skip link, reduced-motion support, WCAG AA contrast on `#0B0F19` / `#111827`, SVG hexagonal shield-and-rings favicon, and `1200×630` Open Graph / Twitter social preview card.

## Project Layout

```text
scop-protocol.github.io/
├── .github/workflows/pages.yml   # GitHub Actions Pages deployment workflow
├── .nojekyll                     # Disables Jekyll processing for branch or Actions deploys
├── assets/
│   ├── favicon.svg               # Hexagonal shield intersecting three capability rings
│   └── og-card.png               # 1200x630 Open Graph / Twitter social share image
├── css/
│   └── styles.css                # Dark-mode technical showcase CSS design system
├── js/
│   └── app.js                    # Five-stage handshake simulator, ARIA tabs & clipboard
└── index.html                    # Single-page technical showcase
```

## Local Preview

Because the site has zero build step or external dependencies, serve the root directory with any static HTTP server:

```bash
python3 -m http.server 8000
```

## Enabling GitHub Pages

1. Push `main` to `https://github.com/scop-protocol/scop-protocol.github.io` (note: GitHub Pages for public org root sites requires the repository visibility to be **Public**, or GitHub Enterprise/Pro if private).
2. Open **Settings → Pages** in `scop-protocol/scop-protocol.github.io`.
3. Under **Build and deployment → Source**, select **GitHub Actions** (recommended; automatically runs [`.github/workflows/pages.yml`](./.github/workflows/pages.yml) on every push to `main`).
   - *Alternative:* Select **Deploy from a branch**, choose branch `main` and folder `/ (root)`, and click **Save** (`.nojekyll` is already included).
4. Once the `Deploy SCOP Static Showcase to GitHub Pages` workflow succeeds, your site will be live at **`https://scop-protocol.github.io/`**.
