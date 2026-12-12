import { createEditorialStage } from "visualize-engine-c";

// You and WebSSH at the top, the six hosts of the run in a row, the
// morning overview at the bottom.

const W = 1120;
const H = 640;
const SLOT_W = 168;
const GAP = 10;
const SHORT = {
  succeeded: "ok",
  "running last": "running",
  "running, WebSSH restarts": "runs on",
  "collected after restart": "collected",
};

const ACCENT = {
  succeeded: "teal",
  failed: "ember",
  "collected after restart": "gold",
  "running last": "gold",
  "running, WebSSH restarts": "orange",
};
const TILE_STATE = {
  succeeded: "promoted",
  failed: "active",
  skipped: "idle",
  waiting: "idle",
};

const CAMERA_PRESETS = {
  overview: { x: 560, y: 320, zoom: 1.0 },
};

export function mount(canvas, ctx = {}) {
  const stage = createEditorialStage(canvas, {
    width: W,
    height: H,
    grid: 16,
    theme: ctx.theme === "dark" ? "dark" : "light",
    cameraPresets: CAMERA_PRESETS,
    initialCamera: "overview",
  });

  function sync(sim = {}) {
    const ids = new Set(["you", "webssh", "approve", "fire", "hosts", "overview"]);
    const hosts = Array.isArray(sim.hosts) ? sim.hosts : [];
    const approving = sim.momentName === "approve";
    const morning = sim.momentName === "morning";
    const restarting = sim.scenario === "webssh-restarts" && sim.momentName === "rest";

    stage.stageNode("you", {
      x: 360, y: 96, w: 190, h: 80, value: "You", sublabel: approving ? "review and confirm" : morning ? "check the results" : "asleep",
      state: approving || morning ? "active" : "muted", accent: "gold", group: "top",
    });
    stage.stageNode("webssh", {
      x: 755, y: 96, w: 190, h: 80, value: "WebSSH",
      sublabel: restarting ? "restarts" : approving ? "stores the approval" : "runs the schedule",
      state: restarting ? "active" : "idle", accent: restarting ? "orange" : "teal", group: "top",
    });
    stage.flowPipe("approve", {
      from: [550, 136], to: [755, 136], label: approving ? "approve · 03:00 daily" : "",
      active: approving, rate: 0.5, accent: "gold", group: "top",
    });
    stage.flowPipe("fire", {
      from: [850, 176], to: [850, 250], label: sim.run === "running" ? "03:00" : "",
      active: sim.run === "running", rate: 0.7, accent: "teal", group: "top",
    });

    stage.track("hosts", {
      x: 560 - (hosts.length * SLOT_W + (hosts.length - 1) * GAP) / 2, y: 270,
      eyebrow: "", slots: hosts.length,
      tiles: hosts.map((h) => ({
        id: `host_${h.name}`,
        key: h.name,
        sublabel: `${h.canary ? "canary · " : h.self ? "WebSSH · " : ""}${SHORT[h.status] || h.status}`,
        state: TILE_STATE[h.status] || "active",
        accent: ACCENT[h.status] || null,
      })),
      slotW: SLOT_W, slotH: 78, gap: GAP, evictEdge: false, leftTick: "", rightTick: "", showLinks: false, group: "hosts",
    });

    const items = [
      ["ok", `${sim.succeeded || 0} succeeded`, "teal", sim.succeeded > 0],
      ["failed", `${sim.failed || 0} failed`, "ember", sim.failed > 0],
      ["skipped", `${sim.skipped || 0} skipped`, "gold", sim.skipped > 0],
      ["run", morning ? (sim.needsAttention ? "Needs attention" : sim.collected ? "Run: unknown" : "Run: succeeded") : "Run: –", sim.needsAttention || sim.collected ? "orange" : "teal", morning],
    ];
    stage.strip("overview", {
      x: 560 - (4 * 220 + 3 * 14) / 2, y: 470, eyebrow: "OVERVIEW IN THE MORNING",
      items: items.map(([id, key, accent, on]) => ({
        id: `ov_${id}`, key, active: Boolean(on) && morning, occupied: Boolean(on), dimmed: !morning, accent,
      })),
      itemW: 220, itemH: 42, gap: 14, group: "overview",
    });

    stage.removeMissing(ids);
  }

  return {
    engineKind: "C",
    getRegisteredIds: () => stage.getRegisteredIds(),
    getCameraPresets: () => stage.getCameraPresets(),
    setFocus: (ids, accents) => stage.setFocus(ids, accents),
    setReveal: (ids) => stage.setReveal(ids),
    setCamera: (preset, zoom) => stage.setCamera(preset || "overview", zoom),
    resetCamera: () => stage.resetCamera(),
    setTheme: (theme) => stage.setTheme(theme === "dark" ? "dark" : "light"),
    resize: () => stage.resize(),
    getCalloutPos: (id) => stage.projectAnchor(id),
    update(dt, sim = {}) {
      const safeDt = Number.isFinite(dt) ? Math.max(0, Math.min(0.1, dt)) : 0.016;
      sync(sim);
      stage.render(safeDt);
    },
  };
}

globalThis.STUDIO_SCENE = { mount };
