import { createEditorialStage } from "visualize-engine-c";

// Laptop and phone on the left, WebSSH in the middle, the SSH host on the
// right; under WebSSH the terminal it keeps, under the host the shell.

const W = 1120;
const H = 640;

const CAMERA_PRESETS = {
  overview: { x: 560, y: 360, zoom: 1.0 },
};

const STATE_ACCENT = { ended: "ember", gone: "ember" };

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
    const ids = new Set(["laptop", "phone", "webssh", "host", "laptop_link", "phone_link", "ssh_link", "terminal", "shell"]);
    const laptopOn = sim.laptop === "attached";
    const phoneOn = sim.phone === "attached";
    const offered = sim.phone === "reconnect offered";
    const restarted = sim.momentName === "restart";

    stage.stageNode("laptop", {
      x: 95, y: 250, w: 170, h: 88, value: "Laptop", sublabel: laptopOn ? "update running" : "lid closed",
      state: laptopOn ? "active" : "muted", accent: "gold", group: "devices",
    });
    stage.stageNode("phone", {
      x: 95, y: 410, w: 170, h: 88, value: "Phone", sublabel: sim.phone || "",
      state: phoneOn || offered ? "active" : "muted", accent: offered ? "teal" : "gold", group: "devices",
    });
    stage.stageNode("webssh", {
      x: 475, y: 290, w: 170, h: 88, value: "WebSSH", sublabel: restarted ? "restarted" : "holds the SSH connection",
      state: restarted ? "active" : "idle", accent: restarted ? "ember" : "teal", group: "core",
    });
    stage.stageNode("host", {
      x: 855, y: 290, w: 170, h: 88, value: "SSH host", sublabel: sim.tmux ? "tmux installed" : "plain shell",
      state: "idle", accent: "cobalt", group: "core",
    });

    stage.flowPipe("laptop_link", {
      from: [265, 294], to: [475, 318], label: laptopOn ? "terminal" : "",
      active: laptopOn, rate: 0.6, accent: "gold", group: "devices",
    });
    stage.flowPipe("phone_link", {
      from: [265, 454], to: [475, 350], label: phoneOn ? "same terminal" : offered ? "reconnect tab" : "",
      active: phoneOn || offered, rate: 0.6, accent: offered ? "teal" : "gold", group: "devices",
    });
    stage.flowPipe("ssh_link", {
      from: [645, 334], to: [855, 334], label: restarted ? "" : "SSH",
      active: !restarted, rate: 0.6, accent: "cobalt", group: "core",
    });

    stage.track("terminal", {
      x: 465, y: 430, eyebrow: "ON WEBSSH", slots: 1,
      tiles: [{
        id: "term", key: "Terminal", sublabel: sim.replay ? "replays recent output" : sim.terminal || "",
        state: sim.terminal === "gone" ? "evicting" : sim.terminal === "running, no tab" ? "promoted" : "active",
        accent: STATE_ACCENT[sim.terminal] || "teal",
      }],
      slotW: 190, slotH: 70, gap: 16, evictEdge: false, leftTick: "", rightTick: "", showLinks: false, group: "core",
    });
    stage.track("shell", {
      x: 845, y: 430, eyebrow: "ON THE HOST", slots: 1,
      tiles: [{
        id: "sh", key: "apt upgrade", sublabel: sim.shell || "",
        state: sim.shell === "ended" ? "evicting" : "active",
        accent: STATE_ACCENT[sim.shell] || "cobalt",
      }],
      slotW: 190, slotH: 70, gap: 16, evictEdge: false, leftTick: "", rightTick: "", showLinks: false, group: "core",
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
