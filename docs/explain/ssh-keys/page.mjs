import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ALL = ["path", "vault", "theft", "reach"];

export const page = {
  slug: "ssh-keys",
  scene: join(HERE, "scene.mjs"),
  title: "Where do my SSH keys live?",
  about: "WebSSH · what is stored where, and what a theft reaches",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "login", label: "Stolen sign-in", defaults: { threat: 0 } },
    { name: "backup", label: "Stolen backup", defaults: { threat: 1 } },
    { name: "server", label: "Server taken over", defaults: { threat: 2 } },
  ],
  controls: [{ id: "moment", label: "Moment", min: 0, max: 3, step: 1, unit: "" }],
  telemetry: [
    { id: "keyState", label: "KEY", formatSrc: "(s) => s.keyState" },
    { id: "inBrowser", label: "BROWSER", formatSrc: "(s) => s.inBrowser" },
    { id: "summary", label: "THIEF GETS", formatSrc: "(s) => s.summary" },
  ],
  steps: [
    {
      step: 0,
      tab: "Upload",
      title: "You upload a key once; the browser keeps only its fingerprint",
      narration:
        "The private key travels once, over HTTPS, to WebSSH. WebSSH seals it with AES-256-GCM, bound to your account. From then on the browser only ever sees its name, fingerprint and public key. There is no button and no API that hands the private key back.",
      focus: ["browser", "upload", "vault"],
      reveal: ["path", "vault"],
      camera: { preset: "path", zoom: 1.04 },
      sim: { moment: 0 },
      callouts: [{ target: "vault", label: "Sealed for your account", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "Connect",
      title: "The key is opened only on the server, only to log in",
      narration:
        "When you open a terminal, WebSSH opens the key in its own memory and logs in to the host. Your browser receives the terminal and nothing else. The key never leaves the server.",
      focus: ["webssh", "login", "stream"],
      reveal: ["path", "vault"],
      camera: { preset: "path", zoom: 1.04 },
      sim: { moment: 1 },
      callouts: [{ target: "stream", label: "Terminal output only", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "Theft",
      title: "What a thief gets depends on what was stolen",
      narration:
        "Pick a case below. A stolen sign-in can make WebSSH use your hosts, but cannot read a key, and protected account changes ask you to confirm your identity again. A stolen backup holds no SSH keys and no saved passwords, but it does hold account data and may hold SECRET_KEY. A server that is taken over while running can open everything it stores.",
      focus: ["thief", "reach"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 2 },
      callouts: [{ target: "reach", label: "Usable is not the same as readable", place: "top" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "What to protect",
      title: "Protect the WebSSH host, its data and its backups",
      narration:
        "WebSSH is trusted infrastructure, not an end-to-end encrypted relay. A copy of the database alone opens nothing, but the server and SECRET_KEY together open everything. Keep the host, DATA_DIR and administrator accounts locked down, encrypt backups, and sign out sessions you do not recognise.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 3 },
      callouts: [],
      tryOut: {
        prompt: "Switch to Stolen backup below and check what is missing from it.",
        checkSrc: "(sim) => sim.threat === 'backup' && sim.reach.keys === 'none' && sim.reach.passwords === 'none'",
        successText: "No SSH keys and no saved passwords: exports leave them out. After a restore you upload keys again.",
      },
    },
  ],
};
