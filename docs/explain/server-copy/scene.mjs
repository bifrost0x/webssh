import { createEditorialStage } from "visualize-engine-c";

// Server A, WebSSH and server B on one line, your browser below WebSSH;
// under server B the target file, at the bottom the transfer queue.

const W = 1120;
const H = 640;
const QUEUE = ["copying", "decision", "done"];

const CAMERA_PRESETS = {
  overview: { x: 560, y: 340, zoom: 1.0 },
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
    const ids = new Set(["src", "webssh", "dst", "browser", "a_in", "b_out", "down", "up", "status", "target", "queue"]);
    const classic = Boolean(sim.classic);
    const cancelled = sim.outcome === "cancel" && sim.moment >= 2;

    stage.stageNode("src", {
      x: 95, y: 250, w: 170, h: 88, value: "Server A", sublabel: "backup.tar · 800 MB",
      state: sim.streaming || classic ? "active" : "idle", accent: "cobalt", group: "servers",
    });
    stage.stageNode("webssh", {
      x: 475, y: 150, w: 170, h: 88, value: "WebSSH", sublabel: classic ? "not involved" : "streams A to B",
      state: sim.streaming ? "active" : classic ? "muted" : "idle", accent: "teal", group: "servers",
    });
    stage.stageNode("dst", {
      x: 855, y: 250, w: 170, h: 88, value: "Server B", sublabel: "/srv/backups",
      state: sim.asking ? "active" : "idle", accent: sim.asking ? "gold" : "cobalt", group: "servers",
    });
    stage.stageNode("browser", {
      x: 475, y: 350, w: 170, h: 80, value: "Your browser",
      sublabel: classic ? `${sim.browserMB} MB over your line` : sim.asking ? "you choose" : "sees progress only",
      state: classic || sim.asking ? "active" : "idle", accent: classic ? "ember" : "gold", group: "browser",
    });

    stage.flowPipe("a_in", {
      from: [265, 280], to: [475, 210], label: classic ? "" : "chunks", visible: !classic,
      active: Boolean(sim.streaming), rate: 0.8, accent: "teal", group: "servers",
    });
    stage.flowPipe("b_out", {
      from: [645, 210], to: [855, 280], label: "", visible: !classic,
      active: Boolean(sim.streaming), rate: 0.8, accent: "teal", group: "servers",
    });
    stage.flowPipe("down", {
      from: [265, 310], to: [475, 380], label: classic ? "download" : "", visible: classic,
      active: classic, rate: 0.5, accent: "ember", group: "browser",
    });
    stage.flowPipe("up", {
      from: [645, 380], to: [855, 310], label: classic ? "upload again" : "", visible: classic,
      active: classic, rate: 0.5, accent: "ember", group: "browser",
    });
    stage.flowPipe("status", {
      from: [560, 238], to: [560, 350], label: classic ? "" : "progress", visible: !classic,
      active: !classic && sim.moment > 0, rate: 0.3, accent: "gold", group: "browser",
    });

    stage.track("target", {
      x: 845, y: 370, eyebrow: "ON SERVER B", slots: 1,
      tiles: [{
        id: "file", key: "backup.tar", sublabel: sim.target || "",
        state: sim.outcome === "replace" && sim.moment === 3 ? "promoted" : cancelled ? "idle" : "active",
        accent: sim.asking ? "gold" : "cobalt",
      }],
      slotW: 210, slotH: 70, gap: 16, evictEdge: false, leftTick: "", rightTick: "", showLinks: false, group: "target",
    });

    const step = sim.moment === 1 ? 0 : sim.moment === 2 ? 1 : sim.moment === 3 ? 2 : -1;
    const label = [
      `Copying ${sim.progress || 0}%`,
      sim.outcome === "cancel" ? "Cancelling" : "File exists: you decide",
      sim.moment === 3 ? `${String(sim.queue || "").replace(/^./, (c) => c.toUpperCase())}` : "Done",
    ];
    stage.strip("queue", {
      x: 560 - (3 * 250 + 2 * 14) / 2, y: 500, eyebrow: "TRANSFER QUEUE",
      items: QUEUE.map((id, i) => ({
        id: `q_${id}`, key: label[i], active: i === step, occupied: i <= step,
        dimmed: classic, accent: i === step && cancelled ? "ember" : i === 1 ? "gold" : "teal",
      })),
      itemW: 250, itemH: 42, gap: 14, group: "queue",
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
