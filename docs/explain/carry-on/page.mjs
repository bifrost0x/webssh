import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ALL = ["devices", "core"];

export const page = {
  slug: "carry-on",
  scene: join(HERE, "scene.mjs"),
  title: "Close the laptop, carry on from your phone",
  about: "WebSSH · a terminal that does not depend on the device you opened it on",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "tmux", label: "With tmux", defaults: { tmux: 1 } },
    { name: "plain", label: "Without tmux", defaults: { tmux: 0 } },
  ],
  controls: [{ id: "moment", label: "Moment", min: 0, max: 3, step: 1, unit: "" }],
  telemetry: [
    { id: "terminal", label: "TERMINAL", formatSrc: "(s) => s.terminal" },
    { id: "shell", label: "SHELL", formatSrc: "(s) => s.shell" },
    { id: "phone", label: "PHONE", formatSrc: "(s) => s.phone" },
  ],
  steps: [
    {
      step: 0,
      tab: "Desk",
      title: "A long update runs in a terminal on your laptop",
      narration:
        "You start a package upgrade on a server. The SSH connection is not held by your laptop: WebSSH opens and keeps it on the WebSSH server. The laptop only shows the terminal.",
      focus: ["laptop", "laptop_link", "webssh"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 0 },
      callouts: [{ target: "webssh", label: "The connection lives here", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "Lid closed",
      title: "You close the lid; the update keeps running",
      narration:
        "The tab is gone, but the terminal is not. WebSSH keeps it running without a browser for up to a day by default, and the upgrade carries on.",
      focus: ["terminal", "shell"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 1 },
      callouts: [{ target: "terminal", label: "Still running, no tab", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "Phone",
      title: "On your phone the same terminal is already there",
      narration:
        "Sign in to WebSSH on your phone. The running terminal opens as a tab by itself and replays its recent output, so you see what the upgrade printed while you were away. Type into it as before.",
      focus: ["phone", "phone_link", "terminal"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 2 },
      callouts: [{ target: "phone", label: "Same terminal", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "Restart",
      title: "tmux decides what survives a restart or sign-out",
      narration:
        "Signing out or restarting WebSSH ends its SSH connections. With tmux the shell keeps running on the host, and every device you sign in on offers it as a reconnect tab. Without tmux the shell ends, and the program in it with it. Choose tmux for the connection, which a saved host remembers, when its work must outlive WebSSH; tmux has to be installed on the host.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 3 },
      callouts: [],
      tryOut: {
        prompt: "Switch to Without tmux below and see what happens to the upgrade after the restart.",
        checkSrc: "(sim) => sim.tmux === false && sim.moment === 3 && sim.shell === 'ended'",
        successText: "Without tmux the shell ended with WebSSH's connection. With tmux it would still be running on the host.",
      },
    },
  ],
};
