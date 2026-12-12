import { createEditorialStage } from "visualize-engine-c";

// Browser tab, WebSSH and the SSH host on one line; below WebSSH the window
// of unacknowledged output in 64 KiB cavities.

const W = 1120;
const H = 640;
const SLOT_KIB = 64;

const CAMERA_PRESETS = {
  overview: { x: 560, y: 340, zoom: 1.0 },
  path: { x: 560, y: 300, zoom: 1.04 },
  window: { x: 560, y: 400, zoom: 1.04 },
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
    const tick = Number(sim.tick) || 0;
    const detached = Boolean(sim.detached);
    const paused = sim.hostState === "paused";
    const ids = new Set(["browser", "webssh", "host", "window", "ws_in", "ws_out", "ssh_in", "ssh_out"]);

    stage.stageNode("browser", {
      x: 95, y: 186, w: 170, h: 88, value: "Browser tab",
      sublabel: detached ? "detached · replay" : sim.stalled ? `oldest frame ${sim.oldestAgeS} s` : "xterm writes output",
      state: detached ? "muted" : "idle", accent: detached ? "ember" : "cobalt", group: "path",
    });
    stage.stageNode("webssh", {
      x: 475, y: 186, w: 170, h: 88, value: "WebSSH",
      sublabel: paused ? "stops reading" : "reads 32 KiB chunks", state: paused ? "active" : "idle",
      accent: "gold", group: "path",
    });
    stage.stageNode("host", {
      x: 855, y: 186, w: 170, h: 88, value: "SSH host",
      sublabel: paused ? "program waits" : tick > 0 ? "program prints" : "shell ready",
      state: paused ? "muted" : "idle", accent: "teal", group: "path",
    });

    stage.flowPipe("ws_out", {
      from: [475, 230], to: [265, 230], laneOffset: 14, label: "output frames",
      active: tick > 0 && !detached, rate: Math.max(0.2, (sim.lastSentKiB || 0) / 128), accent: "cobalt", group: "path",
    });
    stage.flowPipe("ws_in", {
      from: [265, 230], to: [475, 230], laneOffset: -14, label: "acks · keys",
      active: (sim.lastAckKiB || 0) > 0 && !detached, rate: Math.max(0.2, (sim.lastAckKiB || 0) / 128),
      accent: "teal", group: "path",
    });
    stage.flowPipe("ssh_out", {
      from: [855, 230], to: [645, 230], laneOffset: 14, label: "shell output",
      active: tick > 0 && !paused, rate: Math.max(0.2, (sim.lastSentKiB || 0) / 128), accent: "cobalt", group: "path",
    });
    stage.flowPipe("ssh_in", {
      from: [645, 230], to: [855, 230], laneOffset: -14, label: "keys",
      active: (sim.lastAckKiB || 0) > 0 && !detached, rate: 0.3, accent: "teal", group: "path",
    });

    const used = Math.max(0, Math.min(8, Number(sim.slotsUsed) || 0));
    const tiles = [];
    for (let i = 0; i < used; i++) {
      const last = i === used - 1;
      tiles.push({
        id: `frame_${i}`,
        key: `${SLOT_KIB}`,
        sublabel: "KiB sent",
        state: detached ? "evicting" : sim.full && last ? "active" : "idle",
        accent: detached ? "ember" : sim.full ? "gold" : "cobalt",
      });
    }
    stage.track("window", {
      x: 560 - (8 * 72 + 7 * 10) / 2, y: 410, eyebrow: "UNACKED",
      slots: 8, tiles, slotW: 72, slotH: 64, gap: 10, evictEdge: false,
      leftTick: "|← sent", rightTick: "limit →|", showLinks: false, group: "window",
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
