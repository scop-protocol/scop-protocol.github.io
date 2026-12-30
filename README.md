# SCOP Protocol Showcase (`scop-protocol.github.io`)

Official zero-backend, zero-tracker static showcase website for **SCOP (Sovereign Capability & Session Handshake Protocol)** — an open, decentralized Standard (`v1.1`) specified in [`scop-protocol/scop-spec`](https://github.com/scop-protocol/scop-spec).

## Highlights

- **Zero External Runtime Dependencies:** Pure semantic HTML5, Vanilla CSS, and Vanilla JavaScript—no external CDNs, font trackers, analytics scripts, or third-party runtime libraries.
- **Interactive Reference Deployment Topologies Explorer:** Demystifies where the **W3C Solid Pod**, **Trusted Gatekeeper**, **Plugins & Hardware Sensors**, and **Host / Peripheral Surface** reside across **Android Auto & Native AAOS** (including `>5s` split-heartbeat fail-closed tunnel rules), **Smart Home Matter 1.4 & MQTT v5 Hubs**, **Always-On Cloud Agents & Multi-Device WebID Delegation**, and **Zero-Trace Borrowed Guest Hardware**.
- **Deterministic Five-Stage SCOP v1.1 Handshake Simulator with Extensible `supported_protocols`:** Evaluates all `Caller Tier × Principal Mode × Device Context` combinations plus interactive `supported_protocols` toggle chips (`mcp-2026-07-28`, `webrtc-*`, `coap-v1`, `mqtt-v5`, `matter-1.4`, `matrix-messaging`, `com.acme.energy-v1`) and a live `+ Custom Protocol` input (`^[a-z0-9][a-z0-9._-]*$`), including:
  - Fail-closed automotive motion safety interlocks (`webrtc-video` suppressed while driving even for `InnerCircle`);
  - Per-endpoint `permitted_tools` capability partitioning across MCP tools, MQTT pub/sub topic filters (`mqtts://`), Matter CASE Controller actions, and custom vendor protocols;
  - Server-side borrowed-device tier, category, and `"unclassified"` custom-protocol suppression (`guestDevicePolicy.suppressedTiers` + `DELETE <guest_session_uri>` teardown hypermedia);
  - Anti-stalking privacy redaction (`active_mode`, `device_context`, `renegotiate_uri`, and `guest_session_uri` omitted when `matched_tier == "Unknown"`);
  - Capability-Bound Hypermedia (`renegotiate_uri`, `guest_session_uri`, universal `coaps://` `authz_info_uri`) paired with RFC 8288 `Link` headers; and
  - Terminal RFC 9457 `application/problem+json` `403 policy_denied` responses for `Business` and `Unknown` callers during `EmergencyOnly` mode.
- **Accessible & Responsive:** Keyboard-navigable WAI-ARIA tabs, toggle chips, skip link, reduced-motion support, WCAG AA contrast on `#0B0F19` / `#111827`, SVG hexagonal shield-and-rings favicon, and `1200×630` Open Graph / Twitter social preview card.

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
│   └── app.js                    # Five-stage v1.1 simulator, extensible protocols & topology tabs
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
