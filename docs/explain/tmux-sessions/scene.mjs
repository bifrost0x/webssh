import { createEditorialStage } from "visualize-engine-c";

// Tab, WebSSH and host on one line; below the host what runs there, below
// WebSSH the Continue working offer.

const W = 1120;
const H = 640;

const CAMERA_PRESETS = {
  overview: { x: 560, y: 340, zoom: 1.0 },
  host: { x: 700, y: 340, zoom: 1.06 },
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
    const tmux = sim.tmux !== false;
    const ids = new Set(["browser", "webssh", "host", "resume", "ws", "ssh", "onhost"]);

    stage.stageNode("browser", {
      x: 95, y: 186, w: 170, h: 88, value: "Browser tab",
      sublabel: sim.tab ? "terminal open" : sim.asked ? "closed · detach" : "closed",
      state: sim.tab ? "idle" : "muted", accent: "cobalt", group: "path",
    });
    stage.stageNode("webssh", {
      x: 475, y: 186, w: 170, h: 88, value: "WebSSH",
      sublabel: sim.ssh ? `SSH connection #${sim.connections}` : "no SSH connection",
      state: sim.ssh ? "idle" : "muted", accent: "gold", group: "path",
    });
    stage.stageNode("host", {
      x: 855, y: 186, w: 170, h: 88, value: "SSH host",
      sublabel: tmux ? "tmux installed" : "plain shell",
      state: "idle", accent: "teal", group: "path",
    });
    stage.flowPipe("ws", {
      from: [265, 230], to: [475, 230], label: "WebSocket", active: Boolean(sim.tab),
      rate: 0.6, accent: "cobalt", group: "path",
    });
    stage.flowPipe("ssh", {
      from: [645, 230], to: [855, 230], label: "SSH", active: Boolean(sim.ssh),
      rate: 0.6, accent: "gold", group: "path",
    });

    stage.stageNode("resume", {
      x: 230, y: 376, w: 190, h: 76, value: "Continue working",
      sublabel: sim.offered ? "offers the session" : "nothing waiting",
      state: sim.offered ? "active" : "muted", accent: "teal", group: "resume",
    });

    const tiles = [];
    const ended = [];
    const sessionTile = { id: "tile_session", key: tmux ? "tmux" : "shell", sublabel: tmux ? "webssh_demo" : "bash" };
    if (sim.session) tiles.push({ ...sessionTile, state: sim.ssh ? "idle" : "active", accent: "teal" });
    const jobTile = { id: "tile_job", key: "job", sublabel: "build.sh" };
    if (sim.job) tiles.push({ ...jobTile, state: sim.ssh ? "idle" : "active", accent: "teal" });
    if (!sim.session && sim.lost > 0) {
      ended.push({ id: "tile_ended", key: "ended", sublabel: `${sessionTile.key} + job`, state: "evicting", accent: "ember" });
    }
    stage.track("onhost", {
      x: 690, y: 376, eyebrow: "ON THE HOST", slots: 2, tiles, evictedTiles: ended,
      slotW: 100, slotH: 76, gap: 12, evictEdge: ended.length > 0, leftTick: "", rightTick: "",
      evictLabel: "ended", showLinks: false, group: "onhost",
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
