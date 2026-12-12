import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ALL = ["path", "trust", "audit"];

export const page = {
  slug: "host-key-trust",
  scene: join(HERE, "scene.mjs"),
  title: "How WebSSH trusts an SSH host key",
  about: "WebSSH · first use, matching keys and a changed key",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "rotation", label: "Server rebuilt", defaults: { ownerConfirms: 1 } },
    { name: "intercept", label: "Interception", defaults: { ownerConfirms: 0 } },
  ],
  controls: [{ id: "event", label: "Event", min: 0, max: 5, step: 1, unit: "" }],
  telemetry: [
    { id: "presented", label: "PRESENTED", formatSrc: "(s) => s.presented" },
    { id: "result", label: "RESULT", formatSrc: "(s) => s.result" },
    { id: "authSent", label: "LOGIN", formatSrc: "(s) => s.authSent ? 'sent' : 'not sent'" },
  ],
  steps: [
    {
      step: 0,
      tab: "First contact",
      title: "The first connection asks before anything is sent",
      narration:
        "On the first terminal connection to a host, WebSSH shows the key's SHA-256 fingerprint, algorithm, host and port before it logs in. No password or key has been sent yet. Without an answer within 60 seconds the connection closes.",
      focus: ["you", "webssh", "check"],
      reveal: ["path", "trust"],
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 0 },
      callouts: [{ target: "you", label: "Compare out of band", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "Trust",
      title: "Trust and connect saves exactly this key",
      narration:
        "Compare the fingerprint with the server owner or the console, then choose Trust and connect. WebSSH saves exactly that key for your account and this host and port, writes SSH_HOST_KEY_TRUSTED to the audit log and only then logs in.",
      focus: ["trust", "audit", "auth_out"],
      reveal: ALL,
      camera: { preset: "trust", zoom: 1.04 },
      sim: { event: 1 },
      callouts: [{ target: "trust", label: "Saved for your account", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "Reconnect",
      title: "Later connections require the same key",
      narration:
        "The next connection compares the presented key with the saved one. They match, so WebSSH logs in without asking again.",
      focus: ["key_in", "trust", "webssh"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 2 },
      callouts: [{ target: "trust", label: "Match", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "Changed key",
      title: "A changed key is refused before login",
      narration:
        "One day the host presents a different key. WebSSH refuses the connection before logging in, names the presented and the saved fingerprints, and writes SSH_HOST_KEY_MISMATCH to the audit log. It could be a rebuilt server, a new address, or an interception.",
      focus: ["webssh", "host", "audit"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 3 },
      callouts: [{ target: "webssh", label: "No credentials sent", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 4,
      tab: "Remove",
      title: "A confirmed new key starts over at the first-use prompt",
      narration:
        "Do not just delete the old record and retry. Ask the owner first. If they confirm the new fingerprint, remove the old record in the Security Center; its preview shows global trust or other entries that still apply, and an administrator removes global records. The next connection asks again, before anything is sent.",
      focus: ["trust", "you", "check"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 4 },
      callouts: [{ target: "trust", label: "Old record removed", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 5,
      tab: "Trust again",
      title: "Trust and connect saves the new key",
      narration:
        "The prompt shows the new fingerprint; you compare it once more and choose Trust and connect. If the owner did not recognise the fingerprint, nothing changes: the connection stays refused and no login is sent.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 5 },
      callouts: [],
      tryOut: {
        prompt: "Switch to Interception below. The owner does not recognise the new fingerprint: check that no login is sent and the old key stays saved.",
        checkSrc: "(sim) => sim.legit === false && sim.event === 5 && sim.authSent === false && sim.result === 'refused'",
        successText: "Refused, nothing sent, the saved key is unchanged. That is what trust on first use protects.",
      },
    },
  ],
};
