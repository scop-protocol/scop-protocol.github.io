/**
 * SCOP v1.1 — Interactive Capability Handshake Simulator, Extensible Protocol
 * Sandbox & Reference Deployment Topology Controller.
 * Zero external runtime dependencies. Strictly adheres to SPEC.md §1–§6,
 * AGENTS.md architectural invariants, and schemas/access-response.schema.json.
 */
(function () {
  "use strict";

  const GATEKEEPER_URI = "https://gk.sergio.example/scop/access";
  const GUEST_SESSION_URI = "https://gk.sergio.example/scop/guest-sessions/gs_9b1deb4d";
  const CONTEXT_URI = "https://w3id.org/scop/v1/schemas/scop-context.json";
  const PROTOCOL_ID_REGEX = /^[a-z0-9][a-z0-9._-]*$/;

  const BUILTIN_PROTOCOLS = [
    "mcp-2026-07-28",
    "webrtc-video",
    "webrtc-audio",
    "coap-v1",
    "mqtt-v5",
    "matter-1.4",
    "matrix-messaging",
    "com.acme.energy-v1",
    "sandboxed-intake-form"
  ];

  const POLICY = {
    tiers: {
      InnerCircle: {
        webid: "https://alice.example/profile/card#me",
        allowedChannels: [
          "mcp-2026-07-28",
          "webrtc-video",
          "webrtc-audio",
          "coap-v1",
          "mqtt-v5",
          "matter-1.4",
          "com.acme.energy-v1"
        ],
        allowedTools: [
          "read_free_busy",
          "propose_meeting",
          "book_slot",
          "sub:home/sensors/*",
          "pub:home/hvac/target",
          "matter.thermostat.read",
          "matter.thermostat.set_setpoint",
          "acme.inverter.read"
        ],
        callerProtocols: [
          "webrtc-video",
          "webrtc-audio",
          "mcp-2026-07-28",
          "coap-v1",
          "mqtt-v5",
          "matter-1.4",
          "com.acme.energy-v1",
          "sandboxed-intake-form"
        ],
        autoApproveScheduling: true
      },
      Business: {
        webid: "https://recruiter.example/profile/card#me",
        allowedChannels: [
          "mcp-2026-07-28",
          "matrix-messaging",
          "webrtc-audio",
          "mqtt-v5",
          "matter-1.4",
          "com.acme.energy-v1"
        ],
        allowedTools: [
          "read_free_busy",
          "propose_meeting",
          "sub:home/sensors/*",
          "matter.thermostat.read",
          "acme.inverter.read"
        ],
        callerProtocols: [
          "mcp-2026-07-28",
          "webrtc-video",
          "webrtc-audio",
          "matrix-messaging",
          "sandboxed-intake-form"
        ],
        schedulingWindowNote: "Calendar slots scoped to Europe/Lisbon TUE-THU 14:00-17:00 (autoApproveScheduling: false)."
      },
      Unknown: {
        webid: null,
        allowedChannels: ["sandboxed-intake-form"],
        allowedTools: [],
        callerProtocols: ["mcp-2026-07-28", "webrtc-video", "sandboxed-intake-form"]
      }
    },
    guestDevicePolicy: {
      maxSessionTtlSeconds: 900,
      allowPersistentStorage: false,
      permittedCategories: ["social_bridge", "messaging", "intake"],
      suppressedTiers: ["InnerCircle"],
      allowedSocialProjections: ["activitypub-bridge", "matrix-messaging"]
    }
  };

  const DEVICE_CONTEXTS = {
    vehicle_driving: {
      label: "Android Auto / Vehicle (Driving)",
      policy_epoch: 42,
      device_context: {
        device_type: "vehicle",
        motion_state: "driving",
        device_trust: "owner"
      },
      installed_plugins: [
        "webrtc-video",
        "webrtc-audio",
        "mcp-2026-07-28",
        "matrix-messaging",
        "sandboxed-intake-form"
      ]
    },
    vehicle_parked: {
      label: "Android Auto / Vehicle (Parked)",
      policy_epoch: 43,
      device_context: {
        device_type: "vehicle",
        motion_state: "parked",
        device_trust: "owner"
      },
      installed_plugins: [
        "webrtc-video",
        "webrtc-audio",
        "mcp-2026-07-28",
        "matrix-messaging",
        "sandboxed-intake-form"
      ]
    },
    trusted_smartphone: {
      label: "Smartphone (Trusted Device)",
      policy_epoch: 27,
      device_context: {
        device_type: "mobile",
        motion_state: "stationary",
        device_trust: "owner"
      },
      installed_plugins: [
        "webrtc-video",
        "webrtc-audio",
        "mcp-2026-07-28",
        "matrix-messaging",
        "activitypub-bridge",
        "sandboxed-intake-form"
      ]
    },
    home_hub: {
      label: "Smart Home Hub (Matter & MQTT)",
      policy_epoch: 18,
      device_context: {
        device_type: "home_hub",
        motion_state: "stationary",
        device_trust: "owner"
      },
      installed_plugins: [
        "mcp-2026-07-28",
        "webrtc-video",
        "webrtc-audio",
        "matrix-messaging",
        "coap-v1",
        "mqtt-v5",
        "matter-1.4",
        "com.acme.energy-v1",
        "sandboxed-intake-form"
      ]
    },
    borrowed_phone: {
      label: "Borrowed Guest Device",
      policy_epoch: 52,
      device_context: {
        device_type: "mobile",
        motion_state: "stationary",
        device_trust: "ephemeral_guest"
      },
      installed_plugins: [
        "mcp-2026-07-28",
        "mqtt-v5",
        "matter-1.4",
        "com.acme.energy-v1",
        "matrix-messaging",
        "activitypub-bridge",
        "sandboxed-intake-form"
      ]
    }
  };

  /**
   * Gatekeeper / verified plugin-manifest Stage 3 category classifier (SPEC §3.1 Stage 3).
   * Unrecognized custom/vendor extensions resolve fail-closed to 'unclassified'.
   */
  function protocolCategory(protocol) {
    if (protocol.startsWith("mcp-")) return "mcp_tools";
    if (
      protocol.startsWith("webrtc-") ||
      protocol.startsWith("coap-") ||
      protocol.startsWith("mqtt-") ||
      protocol.startsWith("matter-")
    ) {
      return "transport";
    }
    if (
      protocol.startsWith("matrix-") ||
      protocol.startsWith("xmpp-") ||
      protocol.startsWith("mls-")
    ) {
      return "messaging";
    }
    if (protocol.endsWith("-bridge")) return "social_bridge";
    if (protocol === "sandboxed-intake-form") return "intake";
    return "unclassified";
  }

  /**
   * Per-endpoint capability partitioning (SPEC §2.3 & ADR 0008):
   * Each endpoint's SCOPSessionJWT receives ONLY capabilities owned by that plugin.
   */
  function partitionToolsForPlugin(protocol, survivingTools, isCustomSandboxExt) {
    if (protocol.startsWith("mcp-")) {
      return survivingTools.filter((t) =>
        ["read_free_busy", "propose_meeting", "book_slot"].includes(t)
      );
    }
    if (protocol.startsWith("mqtt-")) {
      return survivingTools.filter((t) => t.startsWith("sub:") || t.startsWith("pub:"));
    }
    if (protocol.startsWith("matter-")) {
      return survivingTools.filter((t) => t.startsWith("matter."));
    }
    if (protocol === "com.acme.energy-v1") {
      return survivingTools.filter((t) => t.startsWith("acme."));
    }
    if (isCustomSandboxExt) {
      const prefix = protocol.split(/[^a-z0-9]/)[0] || "ext";
      return [`${prefix}.execute`];
    }
    return [];
  }

  /**
   * Deterministically evaluates the 5-stage SCOP v1.1 Capability Intersection:
   * TierResolution -> ModeFilter -> GuestCategoryOverlay -> LiveHardwareAndSafetyGuards -> CallerProtocols
   *
   * @param {string} callerTier - "InnerCircle" | "Business" | "Unknown"
   * @param {string} currentMode - "Available" | "FocusWork" | "Traveling" | "EmergencyOnly"
   * @param {string} contextKey - key in DEVICE_CONTEXTS
   * @param {string[]} [customCallerProtocols] - optional explicit caller supported_protocols list
   * @param {string[]} [customRegisteredExtensions] - optional user-added custom protocols enabled on Gatekeeper
   */
  function evaluateHandshake(
    callerTier,
    currentMode,
    contextKey,
    customCallerProtocols,
    customRegisteredExtensions
  ) {
    const host = DEVICE_CONTEXTS[contextKey] || DEVICE_CONTEXTS.vehicle_driving;
    const dc = host.device_context;
    const isGuest = dc.device_trust === "ephemeral_guest";
    const stages = [];
    const suppressedMap = new Map();

    const userExtensions = Array.isArray(customRegisteredExtensions)
      ? customRegisteredExtensions.filter(
          (p) => PROTOCOL_ID_REGEX.test(p) && !BUILTIN_PROTOCOLS.includes(p)
        )
      : [];

    const initialTierConfig = POLICY.tiers[callerTier] || POLICY.tiers.Unknown;
    const callerSupported =
      Array.isArray(customCallerProtocols) && customCallerProtocols.length > 0
        ? customCallerProtocols.filter((p) => PROTOCOL_ID_REGEX.test(p))
        : initialTierConfig.callerProtocols;

    // Stage 1: Tier Resolution (InnerCircle > Business > Unknown, + Guest Tier Suppression)
    let effectiveTier = callerTier;
    let guestSuppressedInnerCircle = false;

    const initialAllowedWithExt =
      callerTier === "Unknown"
        ? [...initialTierConfig.allowedChannels]
        : Array.from(new Set([...initialTierConfig.allowedChannels, ...userExtensions]));

    const candidateUniverse = Array.from(
      new Set([...initialAllowedWithExt, ...callerSupported])
    );

    if (isGuest && POLICY.guestDevicePolicy.suppressedTiers.includes(callerTier)) {
      guestSuppressedInnerCircle = true;
      for (const ch of initialAllowedWithExt) {
        if (ch !== "sandboxed-intake-form") {
          suppressedMap.set(ch, "Suppressed server-side by guestDevicePolicy.suppressedTiers");
        }
      }
      effectiveTier = "Unknown";
      stages.push({
        name: "1. Tier Resolution",
        detail: "InnerCircle downgraded to Unknown server-side by guestDevicePolicy.suppressedTiers (vault isolation).",
        badge: "Downgraded -> Unknown",
        tone: "tag-amber"
      });
    } else if (callerTier === "Unknown") {
      stages.push({
        name: "1. Tier Resolution",
        detail: "Unauthenticated caller classified as Unknown (anti-stalking redaction armed).",
        badge: "Unknown",
        tone: "tag-amber"
      });
    } else {
      stages.push({
        name: "1. Tier Resolution",
        detail: `Verified <webid> solid:oidcIssuer + RFC 9449 DPoP proof -> ${effectiveTier}.`,
        badge: effectiveTier,
        tone: "tag-cyan"
      });
    }

    const tierPolicy = POLICY.tiers[effectiveTier];
    let channels =
      effectiveTier === "Unknown"
        ? [...tierPolicy.allowedChannels]
        : Array.from(new Set([...tierPolicy.allowedChannels, ...userExtensions]));
    let tools = [...tierPolicy.allowedTools];

    for (const ch of candidateUniverse) {
      if (!channels.includes(ch) && !suppressedMap.has(ch)) {
        suppressedMap.set(ch, `Not granted to ${effectiveTier} tier policy`);
      }
    }

    // Stage 2: Availability Mode Filter (currentMode)
    let terminalDeny = false;
    if (currentMode === "EmergencyOnly") {
      if (effectiveTier === "Business" || effectiveTier === "Unknown") {
        terminalDeny = true;
        for (const ch of channels) {
          suppressedMap.set(ch, "Blocked by EmergencyOnly mode");
        }
        channels = [];
        tools = [];
        stages.push({
          name: "2. Mode Filter",
          detail: `EmergencyOnly terminally denies all channels & tools for ${effectiveTier} (403 policy_denied).`,
          badge: "Denied (403)",
          tone: "tag-rose"
        });
      } else {
        // InnerCircle in EmergencyOnly: suppress webrtc-video and all physical IoT/actuation/unclassified transports
        const next = [];
        for (const ch of channels) {
          const cat = protocolCategory(ch);
          if (ch === "webrtc-video" || (ch !== "webrtc-audio" && (cat === "transport" || cat === "unclassified"))) {
            suppressedMap.set(ch, "Suppressed by EmergencyOnly physical-actuation & video guard");
          } else {
            next.push(ch);
          }
        }
        channels = next;
        tools = tools.filter((t) => t === "read_free_busy");
        stages.push({
          name: "2. Mode Filter",
          detail: "EmergencyOnly suppressed webrtc-video & physical IoT/actuation transports; voice and read-only tools retained.",
          badge: "Voice / Read-Only",
          tone: "tag-amber"
        });
      }
    } else if (currentMode === "FocusWork") {
      if (effectiveTier === "Business") {
        const next = [];
        for (const ch of channels) {
          if (ch === "webrtc-video" || ch === "webrtc-audio") {
            suppressedMap.set(ch, "Suppressed for Business during FocusWork");
          } else {
            next.push(ch);
          }
        }
        channels = next;
        stages.push({
          name: "2. Mode Filter",
          detail: "FocusWork suppressed synchronous WebRTC for Business; async MCP, messaging & permitted data channels retained.",
          badge: "Async Only",
          tone: "tag-amber"
        });
      } else {
        stages.push({
          name: "2. Mode Filter",
          detail: `FocusWork permits configured ${effectiveTier} channels.`,
          badge: currentMode,
          tone: "tag-cyan"
        });
      }
    } else if (currentMode === "Traveling") {
      if (effectiveTier === "Business") {
        const next = [];
        for (const ch of channels) {
          if (ch === "webrtc-video" || ch === "webrtc-audio") {
            suppressedMap.set(ch, "Suppressed for Business while Traveling");
          } else {
            next.push(ch);
          }
        }
        channels = next;
        stages.push({
          name: "2. Mode Filter",
          detail: "Traveling mode restricts Business callers to asynchronous non-voice/video channels.",
          badge: "Async Only",
          tone: "tag-amber"
        });
      } else {
        stages.push({
          name: "2. Mode Filter",
          detail: `Traveling mode active; deferring motion constraints for ${effectiveTier} to Stage 4 safety guards.`,
          badge: currentMode,
          tone: "tag-cyan"
        });
      }
    } else {
      stages.push({
        name: "2. Mode Filter",
        detail: `Available mode retains all configured ${effectiveTier} channels & tools.`,
        badge: "Available",
        tone: "tag-emerald"
      });
    }

    // Stage 3: Guest Category & Projection Overlay (Gatekeeper-enforced; unclassified stripped fail-closed)
    if (isGuest) {
      const permittedCats = POLICY.guestDevicePolicy.permittedCategories;
      const allowedProj = POLICY.guestDevicePolicy.allowedSocialProjections;
      const beforeCount = channels.length;
      channels = channels.filter((ch) => {
        const cat = protocolCategory(ch);
        if (!permittedCats.includes(cat)) {
          suppressedMap.set(
            ch,
            `Category '${cat}' stripped fail-closed on ephemeral_guest hardware`
          );
          return false;
        }
        if ((cat === "social_bridge" || cat === "messaging") && !allowedProj.includes(ch)) {
          suppressedMap.set(ch, "Projection not in allowedSocialProjections");
          return false;
        }
        return true;
      });
      tools = [];
      stages.push({
        name: "3. Guest Overlay",
        detail:
          beforeCount !== channels.length
            ? "ephemeral_guest stripped mcp_tools, IoT transport & unclassified extensions server-side; retained approved projections."
            : "ephemeral_guest policy active (RAM-only DPoP key, Cache-Control: no-store).",
        badge: "ephemeral_guest",
        tone: "tag-amber"
      });
    } else {
      stages.push({
        name: "3. Guest Overlay",
        detail: "Owner hardware (device_trust: owner); no guest restriction overlay required.",
        badge: "Owner Trust",
        tone: "tag-emerald"
      });
    }

    // Stage 4: Hardware Availability & Fail-Closed Physical Safety Guard
    const activeHostPlugins = Array.from(
      new Set([...host.installed_plugins, ...userExtensions])
    );
    let automotiveVideoSuppressed = false;
    channels = channels.filter((ch) => {
      if (!activeHostPlugins.includes(ch)) {
        suppressedMap.set(ch, `Plugin '${ch}' not active on ${host.label}`);
        return false;
      }
      return true;
    });

    if (dc.device_type === "vehicle" && ["driving", "moving", "unknown"].includes(dc.motion_state)) {
      if (channels.includes("webrtc-video")) {
        channels = channels.filter((ch) => ch !== "webrtc-video");
        suppressedMap.set("webrtc-video", "Suppressed by automotive motion safety interlock");
        automotiveVideoSuppressed = true;
      }
      stages.push({
        name: "4. Safety Interlocks",
        detail: automotiveVideoSuppressed
          ? "Automotive motion guard (motion_state: driving) overrode tier permissions and stripped webrtc-video."
          : "Automotive motion interlock armed (motion_state: driving); no video channel active.",
        badge: automotiveVideoSuppressed ? "Video Locked" : "Motion Guard Armed",
        tone: "tag-amber"
      });
    } else {
      stages.push({
        name: "4. Safety Interlocks",
        detail: `Plugins healthy on ${host.label} (motion_state: ${dc.motion_state}); per-plugin capabilities partitioned.`,
        badge: "Safe",
        tone: "tag-emerald"
      });
    }

    // Stage 5: Caller Protocol Intersection & Hypermedia Envelope
    for (const ch of channels) {
      if (!callerSupported.includes(ch)) {
        suppressedMap.set(ch, "Not requested in caller supported_protocols");
      }
    }
    const matchedChannels = channels.filter((ch) => callerSupported.includes(ch));
    const nonIntakeChannels = matchedChannels.filter((ch) => ch !== "sandboxed-intake-form");

    if (terminalDeny) {
      stages.push({
        name: "5. Caller Intersection",
        detail: "Returned RFC 9457 application/problem+json (403 policy_denied); zero lifecycle URIs emitted.",
        badge: "403 policy_denied",
        tone: "tag-rose"
      });

      return {
        httpStatus: 403,
        httpStatusText: "403 Forbidden",
        bannerState: "state-denied",
        bannerTitle: "Terminal Policy Denial (403 policy_denied)",
        bannerSummary: `EmergencyOnly mode rejects ${effectiveTier} handshakes immediately with RFC 9457 Problem Details and omits renegotiate_uri so automated callers do not retry.`,
        headers: [
          "HTTP/2 403 Forbidden",
          "Content-Type: application/problem+json",
          "Cache-Control: no-store"
        ],
        body: {
          type: "https://w3id.org/scop/problems/policy-denied",
          title: "Capability Access Denied by Active Policy Mode",
          status: 403,
          error_code: "policy_denied",
          detail: "The Principal's Gatekeeper does not accept requests for this trust tier at this time."
        },
        requestProtocols: callerSupported,
        stages,
        activeChannels: [],
        fallbackChannels: [],
        suppressedChannels: Array.from(suppressedMap.entries())
      };
    }

    if (nonIntakeChannels.length > 0) {
      const expiresIn = isGuest ? 120 : currentMode === "EmergencyOnly" ? 60 : 300;
      const endpoints = nonIntakeChannels.map((protocol) => {
        const isCustomExt = userExtensions.includes(protocol);
        const pluginTools = partitionToolsForPlugin(protocol, tools, isCustomExt);

        if (protocol === "webrtc-video") {
          return {
            protocol: "webrtc-video",
            uri: "https://gk.sergio.example/rtc/video",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=rtc/video>"
          };
        }
        if (protocol === "webrtc-audio") {
          const ep = {
            protocol: "webrtc-audio",
            uri: "https://gk.sergio.example/rtc/audio",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=rtc/audio>"
          };
          if (automotiveVideoSuppressed) {
            ep.constraints = "Video suppressed by automotive motion safety interlock.";
          } else if (currentMode === "EmergencyOnly") {
            ep.constraints = "EmergencyOnly voice break-through channel; video & IoT suppressed.";
          }
          return ep;
        }
        if (protocol === "mcp-2026-07-28") {
          const ep = {
            protocol: "mcp-2026-07-28",
            uri: "https://gk.sergio.example/mcp",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=mcp>",
            permitted_tools: pluginTools
          };
          if (effectiveTier === "Business") {
            ep.constraints = POLICY.tiers.Business.schedulingWindowNote;
          } else if (currentMode === "EmergencyOnly") {
            ep.constraints = "Restricted to read-only emergency availability tools.";
          }
          return ep;
        }
        if (protocol === "matrix-messaging") {
          return {
            protocol: "matrix-messaging",
            uri: "https://gk.sergio.example/bridges/matrix",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=bridges/matrix>"
          };
        }
        if (protocol === "coap-v1") {
          return {
            protocol: "coap-v1",
            uri: "coaps://iot.sergio.example:5684/sensors/hvac",
            authz_info_uri: "coaps://iot.sergio.example:5684/ace/token",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=sensors/hvac>"
          };
        }
        if (protocol === "mqtt-v5") {
          const ep = {
            protocol: "mqtt-v5",
            uri: "mqtts://iot.sergio.example:8883/home/telemetry",
            session_token: "<SCOP_DPOP_1_SESSION_JWT:aud=mqtts://iot.sergio.example:8883/home/telemetry>"
          };
          if (pluginTools.length > 0) {
            ep.permitted_tools = pluginTools;
          }
          return ep;
        }
        if (protocol === "matter-1.4") {
          const ep = {
            protocol: "matter-1.4",
            uri: "https://gk.sergio.example/matter/fabric-1",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=matter/fabric-1>"
          };
          if (pluginTools.length > 0) {
            ep.permitted_tools = pluginTools;
          }
          return ep;
        }
        if (protocol === "com.acme.energy-v1") {
          const ep = {
            protocol: "com.acme.energy-v1",
            uri: "wss://iot.sergio.example/acme/energy",
            session_token: "<DPOP_BOUND_SCOP_SESSION_JWT:aud=wss://iot.sergio.example/acme/energy>"
          };
          if (pluginTools.length > 0) {
            ep.permitted_tools = pluginTools;
          }
          return ep;
        }
        const customEp = {
          protocol,
          uri: `wss://iot.sergio.example/ext/${protocol}`,
          session_token: `<DPOP_BOUND_SCOP_SESSION_JWT:aud=ext/${protocol}>`
        };
        if (pluginTools.length > 0) {
          customEp.permitted_tools = pluginTools;
        }
        return customEp;
      });

      const responseBody = {
        status: "granted_scoped",
        matched_tier: effectiveTier,
        active_mode: currentMode
      };

      // ADR-0004: Omit device_context for Business on owner devices unless required by ephemeral_guest
      if (effectiveTier === "InnerCircle" || isGuest) {
        responseBody.device_context = { ...dc };
      }

      responseBody.policy_epoch = host.policy_epoch;
      responseBody.expires_in = expiresIn;
      responseBody.renegotiate_uri = GATEKEEPER_URI;

      if (isGuest) {
        responseBody.guest_session_uri = GUEST_SESSION_URI;
      }

      responseBody.endpoints = endpoints;

      const headers = [
        "HTTP/2 200 OK",
        "Content-Type: application/json",
        ...(isGuest ? ["Cache-Control: no-store, max-age=0"] : []),
        `Link: <${CONTEXT_URI}>; rel="http://www.w3.org/ns/json-ld#context"; type="application/ld+json"`,
        `Link: <${GATEKEEPER_URI}>; rel="https://w3id.org/scop/rel/renegotiate"`,
        ...(isGuest ? [`Link: <${GUEST_SESSION_URI}>; rel="https://w3id.org/scop/rel/guest-session"`] : [])
      ];

      stages.push({
        name: "5. Caller Intersection",
        detail: `Granted ${endpoints.length} sender-constrained endpoint(s) (expires_in: ${expiresIn}s) with per-plugin permitted_tools & renegotiate_uri${isGuest ? " + guest_session_uri" : ""}.`,
        badge: "200 granted_scoped",
        tone: "tag-emerald"
      });

      const hasExtendedIoT = nonIntakeChannels.some(
        (ch) => ch === "mqtt-v5" || ch === "matter-1.4" || ch === "com.acme.energy-v1" || userExtensions.includes(ch)
      );

      let summary = `Minted ${endpoints.length} sender-constrained endpoint token(s) for ${effectiveTier} under ${currentMode} mode.`;
      if (automotiveVideoSuppressed) {
        summary = "Physical safety precedence: webrtc-video was suppressed because the vehicle is driving, even for an InnerCircle caller. Hands-free audio and MCP remain available.";
      } else if (isGuest) {
        summary = "Guest roaming policy: MCP, MQTT/Matter transports, and unclassified vendor extensions were stripped server-side; only approved matrix-messaging was granted with rolling 120s TTL and DELETE guest_session_uri.";
      } else if (contextKey === "trusted_smartphone" && effectiveTier === "InnerCircle") {
        summary = "Trusted owner smartphone: full owner hardware trust (device_type: mobile, device_trust: owner) grants video, audio, and partitioned MCP tools—contrasting with driving motion locks and borrowed guest vault suppression.";
      } else if (hasExtendedIoT && contextKey === "home_hub") {
        summary = "Extensible Smart Home grant: negotiated encrypted mqtts:// (SCOP-DPOP-1), Gatekeeper-mediated matter-1.4 CASE bridge, and vendor profiles—partitioning permitted_tools strictly per plugin.";
      } else if (effectiveTier === "Business" && (contextKey === "home_hub" || contextKey === "trusted_smartphone")) {
        summary = "Scoped Business grant: device_context telemetry is omitted for privacy (ADR-0004), book_slot is excluded from permitted_tools, and proposals obey the Europe/Lisbon window.";
      }

      return {
        httpStatus: 200,
        httpStatusText: "200 OK",
        bannerState: "state-granted",
        bannerTitle: "Context-Adapted Scoped Grant (granted_scoped)",
        bannerSummary: summary,
        headers,
        body: responseBody,
        requestProtocols: callerSupported,
        stages,
        activeChannels: nonIntakeChannels,
        fallbackChannels: [],
        suppressedChannels: Array.from(suppressedMap.entries()).filter(([ch]) => ch !== "sandboxed-intake-form")
      };
    }

    // Fallback to Unknown / sandboxed-intake-form (SPEC §3.1 Stage 5)
    const intakeAllowed =
      POLICY.tiers.Unknown.allowedChannels.includes("sandboxed-intake-form") &&
      (!isGuest || POLICY.guestDevicePolicy.permittedCategories.includes("intake")) &&
      activeHostPlugins.includes("sandboxed-intake-form");

    if (intakeAllowed) {
      const responseBody = {
        status: "restricted_fallback",
        matched_tier: effectiveTier
      };

      if (effectiveTier !== "Unknown") {
        responseBody.active_mode = currentMode;
        if (effectiveTier === "InnerCircle" || isGuest) {
          responseBody.device_context = { ...dc };
        }
        if (isGuest) {
          responseBody.guest_session_uri = GUEST_SESSION_URI;
        }
      }

      responseBody.endpoints = [
        {
          protocol: "sandboxed-intake-form",
          uri: "https://gk.sergio.example/intake/public"
        }
      ];

      const headers = [
        "HTTP/2 200 OK",
        "Content-Type: application/json",
        ...(isGuest ? ["Cache-Control: no-store, max-age=0"] : []),
        `Link: <${CONTEXT_URI}>; rel="http://www.w3.org/ns/json-ld#context"; type="application/ld+json"`,
        ...(isGuest && effectiveTier !== "Unknown"
          ? [`Link: <${GUEST_SESSION_URI}>; rel="https://w3id.org/scop/rel/guest-session"`]
          : [])
      ];

      stages.push({
        name: "5. Caller Intersection",
        detail: "Zero privileged channels matched; routed to sandboxed-intake-form with telemetry & lifecycle *_uri fields redacted.",
        badge: "200 restricted_fallback",
        tone: "tag-amber"
      });

      const summary = guestSuppressedInnerCircle
        ? "Borrowed device vault protection: guestDevicePolicy.suppressedTiers downgraded InnerCircle to Unknown server-side so private vaults never enter the guest device's RAM."
        : "Anti-stalking privacy invariant: fallback callers receive only the rate-limited sandboxed-intake-form while active_mode, device_context, renegotiate_uri, and guest_session_uri are redacted for Unknown.";

      return {
        httpStatus: 200,
        httpStatusText: "200 OK",
        bannerState: "state-fallback",
        bannerTitle: "Privacy-Minimized Fallback (restricted_fallback)",
        bannerSummary: summary,
        headers,
        body: responseBody,
        requestProtocols: callerSupported,
        stages,
        activeChannels: [],
        fallbackChannels: ["sandboxed-intake-form"],
        suppressedChannels: Array.from(suppressedMap.entries()).filter(([ch]) => ch !== "sandboxed-intake-form")
      };
    }

    // Empty intersection 403
    return {
      httpStatus: 403,
      httpStatusText: "403 Forbidden",
      bannerState: "state-denied",
      bannerTitle: "Empty Capability Intersection (403 empty_intersection)",
      bannerSummary: "Zero compatible protocols survived the five-stage intersection and no intake fallback applies.",
      headers: ["HTTP/2 403 Forbidden", "Content-Type: application/problem+json"],
      body: {
        type: "https://w3id.org/scop/problems/empty-intersection",
        title: "Empty Three-Way Capability Intersection",
        status: 403,
        error_code: "empty_intersection",
        detail: "No mutually supported channels survived policy and device safety evaluation."
      },
      requestProtocols: callerSupported,
      stages,
      activeChannels: [],
      fallbackChannels: [],
      suppressedChannels: Array.from(suppressedMap.entries())
    };
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /**
   * Safe, zero-dependency JSON syntax highlighter
   */
  function highlightJson(obj) {
    const json = JSON.stringify(obj, null, 2);
    const tokenRegex = /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|[{}[\],:])/g;

    let result = "";
    let lastIndex = 0;
    let match;

    while ((match = tokenRegex.exec(json)) !== null) {
      if (match.index > lastIndex) {
        result += escapeHtml(json.slice(lastIndex, match.index));
      }
      const token = match[0];
      if (token.startsWith('"')) {
        if (token.endsWith(":")) {
          const keyPart = token.slice(0, -1);
          result += `<span class="tok-key">${escapeHtml(keyPart)}</span><span class="tok-punct">:</span>`;
        } else {
          result += `<span class="tok-str">${escapeHtml(token)}</span>`;
        }
      } else if (/^(true|false|null)$/.test(token)) {
        result += `<span class="tok-bool">${token}</span>`;
      } else if (/^-?\d/.test(token)) {
        result += `<span class="tok-num">${token}</span>`;
      } else {
        result += `<span class="tok-punct">${escapeHtml(token)}</span>`;
      }
      lastIndex = tokenRegex.lastIndex;
    }

    if (lastIndex < json.length) {
      result += escapeHtml(json.slice(lastIndex));
    }
    return result;
  }

  /**
   * Reusable accessible WAI-ARIA tablist binder
   */
  function bindAriaTablist(tabSelector, panelSelector) {
    const tabs = Array.from(document.querySelectorAll(tabSelector));
    const panels = Array.from(document.querySelectorAll(panelSelector));
    if (tabs.length === 0) return () => {};

    function activate(nextTab, moveFocus) {
      tabs.forEach((tab) => {
        const isSelected = tab === nextTab;
        tab.setAttribute("aria-selected", String(isSelected));
        tab.tabIndex = isSelected ? 0 : -1;
      });
      panels.forEach((panel) => {
        panel.hidden = panel.id !== nextTab.getAttribute("aria-controls");
      });
      if (moveFocus) {
        nextTab.focus();
      }
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activate(tab, false));
      tab.addEventListener("keydown", (e) => {
        let targetIdx = null;
        if (e.key === "ArrowRight") targetIdx = (idx + 1) % tabs.length;
        if (e.key === "ArrowLeft") targetIdx = (idx - 1 + tabs.length) % tabs.length;
        if (e.key === "Home") targetIdx = 0;
        if (e.key === "End") targetIdx = tabs.length - 1;
        if (targetIdx !== null) {
          e.preventDefault();
          activate(tabs[targetIdx], true);
        }
      });
    });

    return (targetTabId, moveFocus) => {
      const found = tabs.find((t) => t.id === targetTabId);
      if (found) activate(found, Boolean(moveFocus));
    };
  }

  function initDom() {
    if (typeof document === "undefined") return;

    // 1. Mobile Navigation Drawer
    const navToggle = document.getElementById("nav-toggle-btn");
    const navLinks = document.getElementById("primary-nav-links");
    if (navToggle && navLinks) {
      navToggle.addEventListener("click", () => {
        const expanded = navToggle.getAttribute("aria-expanded") === "true";
        navToggle.setAttribute("aria-expanded", String(!expanded));
        navLinks.classList.toggle("is-open", !expanded);
      });

      navLinks.querySelectorAll("a").forEach((link) => {
        link.addEventListener("click", () => {
          navToggle.setAttribute("aria-expanded", "false");
          navLinks.classList.remove("is-open");
        });
      });
    }

    // 2. Interactive Handshake Simulator & Extensible supported_protocols Chips
    const tierSelect = document.getElementById("sim-caller-tier");
    const modeSelect = document.getElementById("sim-principal-mode");
    const contextSelect = document.getElementById("sim-device-context");
    const presetButtons = Array.from(document.querySelectorAll(".preset-btn"));
    const chipsContainer = document.getElementById("sim-protocol-chips");
    const customForm = document.getElementById("sim-custom-proto-form");
    const customInput = document.getElementById("sim-custom-proto-input");
    const customFeedback = document.getElementById("sim-custom-proto-feedback");
    const bannerEl = document.getElementById("sim-outcome-banner");
    const titleEl = document.getElementById("sim-outcome-title");
    const statusBadgeEl = document.getElementById("sim-status-badge");
    const summaryEl = document.getElementById("sim-outcome-summary");
    const stageListEl = document.getElementById("sim-stage-list");
    const channelPillsEl = document.getElementById("sim-channel-pills");
    const headersEl = document.getElementById("sim-response-headers");
    const jsonOutputEl = document.getElementById("sim-json-output");
    const copyBtn = document.getElementById("sim-copy-btn");
    const copyLabel = document.getElementById("sim-copy-label");

    let availableChips = [...BUILTIN_PROTOCOLS];
    let selectedProtocols = new Set(["webrtc-video", "webrtc-audio", "mcp-2026-07-28"]);
    let userCustomExtensions = new Set();
    let currentRawJson = "";

    function renderProtocolChips() {
      if (!chipsContainer) return;
      chipsContainer.innerHTML = availableChips
        .map((proto) => {
          const active = selectedProtocols.has(proto);
          return `<button type="button" class="proto-toggle-chip" data-proto="${escapeHtml(proto)}" aria-pressed="${active}">
            <span class="proto-chip-check" aria-hidden="true">${active ? "✓" : "+"}</span>
            <span>${escapeHtml(proto)}</span>
          </button>`;
        })
        .join("");

      chipsContainer.querySelectorAll(".proto-toggle-chip").forEach((chip) => {
        chip.addEventListener("click", () => {
          const proto = chip.getAttribute("data-proto");
          if (!proto) return;
          if (selectedProtocols.has(proto)) {
            if (selectedProtocols.size === 1) {
              if (customFeedback) {
                customFeedback.textContent = "supported_protocols requires at least 1 protocol (minItems: 1).";
                customFeedback.className = "custom-proto-feedback is-error";
              }
              return;
            }
            selectedProtocols.delete(proto);
          } else {
            selectedProtocols.add(proto);
          }
          if (customFeedback) {
            customFeedback.textContent = "";
            customFeedback.className = "custom-proto-feedback";
          }
          renderProtocolChips();
          renderSimulator();
        });
      });
    }

    function applyPresetButton(btn) {
      if (!btn || !tierSelect || !modeSelect || !contextSelect) return;
      tierSelect.value = btn.dataset.tier;
      modeSelect.value = btn.dataset.mode;
      contextSelect.value = btn.dataset.context;
      if (btn.dataset.protocols) {
        const list = btn.dataset.protocols
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (list.length > 0) {
          selectedProtocols = new Set(list);
        }
      } else {
        const tierDefaults = (POLICY.tiers[btn.dataset.tier] || POLICY.tiers.Unknown).callerProtocols;
        selectedProtocols = new Set(tierDefaults);
      }
      if (customFeedback) {
        customFeedback.textContent = "";
        customFeedback.className = "custom-proto-feedback";
      }
      renderProtocolChips();
      renderSimulator();
    }

    function syncPresetActiveState(tier, mode, ctx) {
      const currentKey = Array.from(selectedProtocols).sort().join(",");
      presetButtons.forEach((btn) => {
        const expectedProtos = btn.dataset.protocols
          ? btn.dataset.protocols
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
              .sort()
              .join(",")
          : null;
        const matches =
          btn.dataset.tier === tier &&
          btn.dataset.mode === mode &&
          btn.dataset.context === ctx &&
          (!expectedProtos || expectedProtos === currentKey);
        btn.classList.toggle("is-active", matches);
      });
    }

    function renderSimulator() {
      if (!tierSelect || !modeSelect || !contextSelect) return;
      const tier = tierSelect.value;
      const mode = modeSelect.value;
      const ctx = contextSelect.value;

      syncPresetActiveState(tier, mode, ctx);

      const res = evaluateHandshake(
        tier,
        mode,
        ctx,
        Array.from(selectedProtocols),
        Array.from(userCustomExtensions)
      );
      currentRawJson = JSON.stringify(res.body, null, 2);

      // Update outcome banner
      bannerEl.className = `sim-outcome-banner ${res.bannerState}`;
      titleEl.textContent = res.bannerTitle;
      summaryEl.textContent = res.bannerSummary;

      statusBadgeEl.textContent = `HTTP ${res.httpStatusText}`;
      statusBadgeEl.className =
        "trace-badge " +
        (res.bannerState === "state-granted"
          ? "tag-emerald"
          : res.bannerState === "state-fallback"
            ? "tag-amber"
            : "tag-rose");

      // Render 5-stage trace
      stageListEl.innerHTML = res.stages
        .map(
          (st) => `
          <li class="trace-stage">
            <div class="trace-stage-left">
              <span class="trace-stage-name">${escapeHtml(st.name)}</span>
              <span class="trace-stage-detail">${escapeHtml(st.detail)}</span>
            </div>
            <span class="trace-badge ${escapeHtml(st.tone)}">${escapeHtml(st.badge)}</span>
          </li>`
        )
        .join("");

      // Render channel pills
      const pillFragments = [];
      res.activeChannels.forEach((ch) => {
        pillFragments.push(
          `<span class="channel-pill channel-pill-active" title="Granted sender-constrained channel">✓ ${escapeHtml(ch)}</span>`
        );
      });
      res.fallbackChannels.forEach((ch) => {
        pillFragments.push(
          `<span class="channel-pill channel-pill-fallback" title="Privacy-minimized fallback">↪ ${escapeHtml(ch)}</span>`
        );
      });
      res.suppressedChannels.forEach(([ch, reason]) => {
        pillFragments.push(
          `<span class="channel-pill channel-pill-suppressed" title="${escapeHtml(reason)}">× ${escapeHtml(ch)}</span>`
        );
      });
      channelPillsEl.innerHTML = pillFragments.join("");

      // Render HTTP headers & JSON body
      headersEl.textContent = res.headers.join("\n");
      jsonOutputEl.innerHTML = `<code>${highlightJson(res.body)}</code>`;
    }

    if (tierSelect && modeSelect && contextSelect) {
      [tierSelect, modeSelect, contextSelect].forEach((sel) => {
        sel.addEventListener("change", renderSimulator);
      });

      presetButtons.forEach((btn) => {
        btn.addEventListener("click", () => applyPresetButton(btn));
      });

      if (customForm && customInput) {
        customForm.addEventListener("submit", (e) => {
          e.preventDefault();
          const raw = customInput.value.trim().toLowerCase();
          if (!raw) return;
          if (raw.length > 64 || !PROTOCOL_ID_REGEX.test(raw)) {
            if (customFeedback) {
              customFeedback.textContent = "Invalid ID: must match ^[a-z0-9][a-z0-9._-]*$ (1..64 chars).";
              customFeedback.className = "custom-proto-feedback is-error";
            }
            return;
          }
          if (!availableChips.includes(raw)) {
            availableChips.push(raw);
            userCustomExtensions.add(raw);
          }
          selectedProtocols.add(raw);
          customInput.value = "";
          if (customFeedback) {
            const cat = protocolCategory(raw);
            customFeedback.textContent = `Added '${raw}' (Gatekeeper category: ${cat}).`;
            customFeedback.className = "custom-proto-feedback is-ok";
          }
          renderProtocolChips();
          renderSimulator();
        });
      }

      if (copyBtn && copyLabel) {
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(currentRawJson);
            copyLabel.textContent = "Copied!";
            setTimeout(() => {
              copyLabel.textContent = "Copy JSON";
            }, 1600);
          } catch (_err) {
            copyLabel.textContent = "Select & Copy";
          }
        });
      }

      const initialPreset = document.getElementById("preset-driving-safety");
      if (initialPreset) {
        applyPresetButton(initialPreset);
      } else {
        renderProtocolChips();
        renderSimulator();
      }
    }

    // 3. Accessible WAI-ARIA Tabs for Wire Protocol Walkthrough & Deployment Topologies
    bindAriaTablist('#wire-protocol .wire-tab[role="tab"]', '#wire-protocol .wire-panel[role="tabpanel"]');
    const activateTopologyTab = bindAriaTablist('#topologies .wire-tab[role="tab"]', '#topologies .wire-panel[role="tabpanel"]');

    // 4. Cross-links from Use Cases -> Topologies & Topologies -> Simulator Presets
    document.querySelectorAll("[data-select-topology]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-select-topology");
        const targetTabId = `topo-tab-${key}`;
        activateTopologyTab(targetTabId, false);
        const section = document.getElementById("topologies");
        if (section) {
          section.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    });

    document.querySelectorAll("[data-sim-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const presetId = btn.getAttribute("data-sim-preset");
        const targetPreset = presetId ? document.getElementById(presetId) : null;
        if (targetPreset) {
          applyPresetButton(targetPreset);
        }
        const simSection = document.getElementById("simulator");
        if (simSection) {
          simSection.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    });

    // 5. Copy buttons inside Wire Protocol panels
    document.querySelectorAll(".wire-copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetId = btn.getAttribute("data-copy-target");
        const pre = targetId ? document.getElementById(targetId) : null;
        if (!pre) return;
        try {
          await navigator.clipboard.writeText(pre.innerText);
          const original = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(() => {
            btn.textContent = original;
          }, 1500);
        } catch (_err) {
          btn.textContent = "Error";
        }
      });
    });
  }

  // Export for automated Node conformance testing while auto-initializing in browser
  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      evaluateHandshake,
      protocolCategory,
      partitionToolsForPlugin,
      DEVICE_CONTEXTS,
      POLICY,
      BUILTIN_PROTOCOLS
    };
  }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initDom);
    } else {
      initDom();
    }
  }
})();
