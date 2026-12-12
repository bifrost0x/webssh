import { createEditorialStage } from "visualize-engine-c";

// Browser, WebSSH and the SSH host on one line; the sealed key under
// WebSSH; from the theft step a thief tile and what it reaches.

const W = 1120;
const H = 640;
const ASSETS = [
  ["keys", "SSH keys"],
  ["passwords", "Passwords"],
  ["account", "Account data"],
  ["secret", "SECRET_KEY"],
];
const WORD = { use: "usable", read: "exposed", maybe: "if stored", none: "safe" };
const THIEF = {
  login: { x: 95, value: "Stolen sign-in", sublabel: "acts as you in WebSSH" },
  backup: { x: 855, value: "Stolen backup", sublabel: "an export archive" },
  server: { x: 855, value: "Server taken over", sublabel: "runs as WebSSH" },
};

const CAMERA_PRESETS = {
  overview: { x: 560, y: 380, zoom: 1.0 },
  path: { x: 560, y: 330, zoom: 1.04 },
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
    const ids = new Set(["browser", "webssh", "host", "upload", "stream", "login", "vault", "reach"]);
    const reach = sim.reach || {};
    const serverTaken = sim.showTheft && sim.threat === "server";

    stage.stageNode("browser", {
      x: 95, y: 236, w: 170, h: 88, value: "Your browser", sublabel: "holds the fingerprint",
      state: sim.uploading ? "active" : "idle", accent: "gold", group: "path",
    });
    stage.stageNode("webssh", {
      x: 475, y: 236, w: 170, h: 88, value: "WebSSH",
      sublabel: serverTaken ? "taken over" : sim.connecting ? "opens the key" : "seals the key",
      state: serverTaken || sim.connecting ? "active" : "idle", accent: serverTaken ? "ember" : "teal", group: "path",
    });
    stage.stageNode("host", {
      x: 855, y: 236, w: 170, h: 88, value: "SSH host", sublabel: sim.connecting ? "you are logged in" : "your server",
      state: sim.connecting ? "active" : "idle", accent: "cobalt", group: "path",
    });
    stage.flowPipe("upload", {
      from: [265, 266], to: [475, 266], label: sim.uploading ? "key, once, over HTTPS" : "",
      active: Boolean(sim.uploading), rate: 0.5, accent: "gold", group: "path",
    });
    stage.flowPipe("stream", {
      from: [475, 298], to: [265, 298], label: sim.connecting ? "terminal only" : "",
      active: Boolean(sim.connecting), rate: 0.7, accent: "teal", group: "path",
    });
    stage.flowPipe("login", {
      from: [645, 280], to: [855, 280], label: sim.connecting ? "SSH login" : "",
      active: Boolean(sim.connecting), rate: 0.6, accent: "cobalt", group: "path",
    });

    stage.track("vault", {
      x: 465, y: 370, eyebrow: "ON THE WEBSSH SERVER", slots: 1,
      tiles: [{
        id: "key", key: "SSH key",
        sublabel: sim.connecting ? "open in memory" : "sealed · AES-256-GCM",
        state: sim.connecting ? "active" : reach.keys === "read" ? "evicting" : "idle",
        accent: reach.keys === "read" ? "ember" : "teal",
      }],
      slotW: 190, slotH: 70, gap: 16, evictEdge: false, leftTick: "", rightTick: "", showLinks: false, group: "vault",
    });

    if (sim.showTheft) {
      const t = THIEF[sim.threat] || THIEF.login;
      ids.add("thief");
      ids.add("thief_link");
      stage.stageNode("thief", {
        x: t.x, y: 370, w: 170, h: 70, value: t.value, sublabel: t.sublabel,
        state: "active", accent: "ember", group: "theft",
      });
      stage.arcLink("thief_link", {
        from: "thief", to: "webssh",
        active: true, pulse: true, accent: "ember", curveDip: 30, group: "theft",
      });
    }

    const itemW = 236;
    const gap = 14;
    stage.strip("reach", {
      x: 560 - (ASSETS.length * itemW + (ASSETS.length - 1) * gap) / 2, y: 510,
      eyebrow: "WHAT THE THIEF GETS",
      items: ASSETS.map(([id, label]) => ({
        id: `reach_${id}`, key: sim.showTheft ? `${label} · ${WORD[reach[id]] || WORD.none}` : label,
        active: reach[id] === "read" || reach[id] === "maybe",
        occupied: reach[id] === "read" || reach[id] === "use" || reach[id] === "maybe",
        dimmed: sim.showTheft && reach[id] === "none",
        accent: reach[id] === "read" ? "ember" : reach[id] === "maybe" ? "orange" : "gold",
      })),
      itemW, itemH: 42, gap, group: "reach",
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
