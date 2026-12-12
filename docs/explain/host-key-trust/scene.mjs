import { createEditorialStage } from "visualize-engine-c";

// You, WebSSH and the host on one line; below WebSSH the saved keys of the
// account and the audit entries.

const W = 1120;
const H = 640;
const AUDIT = ["SSH_HOST_KEY_TRUSTED", "SSH_HOST_KEY_MISMATCH"];

const CAMERA_PRESETS = {
  overview: { x: 560, y: 340, zoom: 1.0 },
  trust: { x: 560, y: 380, zoom: 1.04 },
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
    const refused = sim.result === "refused";
    const prompt = sim.result === "prompt";
    const ids = new Set(["you", "webssh", "host", "key_in", "auth_out", "check", "trust", "audit"]);

    stage.stageNode("you", {
      x: 95, y: 186, w: 170, h: 88, value: "You",
      sublabel: prompt ? "compare fingerprint" : sim.eventName === "removed" || sim.eventName === "trust-new" ? (sim.legit ? "owner confirmed" : "owner: not ours") : "terminal",
      state: prompt ? "active" : "idle", accent: "gold", group: "path",
    });
    stage.stageNode("webssh", {
      x: 475, y: 186, w: 170, h: 88, value: "WebSSH",
      sublabel: prompt ? "asks before login" : refused ? "refuses · no login" : "key matches",
      state: refused ? "active" : "idle", accent: refused ? "ember" : "teal", group: "path",
    });
    stage.stageNode("host", {
      x: 855, y: 186, w: 170, h: 88, value: "SSH host",
      sublabel: String(sim.presented || ""), state: "idle", accent: "cobalt", group: "path",
    });
    stage.flowPipe("key_in", {
      from: [855, 230], to: [645, 230], laneOffset: 14, label: "host key", active: true,
      rate: 0.5, accent: sim.match ? "teal" : "cobalt", group: "path",
    });
    stage.flowPipe("auth_out", {
      from: [645, 230], to: [855, 230], laneOffset: -14, label: "login", active: Boolean(sim.authSent),
      rate: 0.6, accent: "teal", group: "path",
    });
    stage.flowPipe("check", {
      from: [265, 230], to: [475, 230], label: prompt ? "Trust and connect?" : "", active: prompt,
      rate: 0.4, accent: "gold", group: "path",
    });

    const saved = Array.isArray(sim.saved) ? sim.saved : [];
    stage.track("trust", {
      x: 465, y: 350, eyebrow: "YOUR SAVED KEY", slots: 1,
      tiles: saved.map((k, i) => ({
        id: `key_${i}`, key: "host key", sublabel: k,
        state: sim.match && sim.presented === k ? "active" : refused ? "idle" : "idle", accent: "teal",
      })),
      slotW: 190, slotH: 70, gap: 16, evictEdge: false, leftTick: "", rightTick: "", showLinks: false, group: "trust",
    });

    stage.strip("audit", {
      x: 560 - (2 * 236 + 14) / 2, y: 476, eyebrow: "AUDIT LOG",
      items: AUDIT.map((name) => ({
        id: `audit_${name}`, key: name.replace("SSH_HOST_KEY_", ""), occupied: sim.audit === name,
        active: sim.audit === name, accent: name.endsWith("MISMATCH") ? "ember" : "teal",
      })),
      itemW: 236, itemH: 42, gap: 14, group: "audit",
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
