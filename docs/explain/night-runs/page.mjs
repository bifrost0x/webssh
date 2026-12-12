import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ALL = ["top", "hosts", "overview"];

export const page = {
  slug: "night-runs",
  scene: join(HERE, "scene.mjs"),
  title: "One workflow, six hosts, 3 a.m.",
  about: "WebSSH · scheduled automation with a canary and honest results",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "green", label: "All goes well", defaults: { scenario: 0 } },
    { name: "canary-fails", label: "Canary fails", defaults: { scenario: 1 } },
    { name: "webssh-restarts", label: "WebSSH restarts", defaults: { scenario: 2 } },
  ],
  controls: [{ id: "moment", label: "Moment", min: 0, max: 3, step: 1, unit: "" }],
  telemetry: [
    { id: "run", label: "RUN", formatSrc: "(s) => s.run" },
    { id: "succeeded", label: "OK", formatSrc: "(s) => `${s.succeeded}/6`" },
    { id: "skipped", label: "SKIPPED", formatSrc: "(s) => String(s.skipped)" },
  ],
  steps: [
    {
      step: 0,
      tab: "Approve",
      title: "Nothing runs at night that you did not approve by day",
      narration:
        "Build the workflow from one of the templates, pick the hosts or a group, and choose daily at 03:00. WebSSH shows the exact commands and hosts; you confirm the host count and your identity. Any later change to the workflow, the hosts or their credentials ends that approval.",
      focus: ["you", "approve", "webssh"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 0 },
      callouts: [{ target: "approve", label: "Exact commands, exact hosts", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "03:00",
      title: "At 03:00 one host goes first, on its own",
      narration:
        "With Stop on error, which is on by default, the first host is the canary. Only when it succeeds do the other hosts start. A change that breaks something reaches one host, not six.",
      focus: ["hosts", "fire"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 1 },
      callouts: [{ target: "hosts", label: "Canary first", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "The rest",
      title: "Then four at a time, and the WebSSH host last",
      narration:
        "Pick a case below. If the canary succeeded, the other hosts run, at most four at a time. The host that runs WebSSH itself comes last and alone, because an update there can restart WebSSH. Its steps keep running on the host even then, on any host with systemd or setsid. If the canary failed, no other host starts.",
      focus: ["hosts"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 2 },
      callouts: [{ target: "hosts", label: "Only if the canary succeeded", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "Morning",
      title: "In the morning, the overview says what really happened",
      narration:
        "Overview shows the run, and a failed run of the last day under Needs attention. After a restart, WebSSH fetches the exit status from the host, but reports the run as unknown, because it was not watching the whole time. Compare hosts groups identical output, so the odd one stands out.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 3 },
      callouts: [],
      tryOut: {
        prompt: "Switch to Canary fails below and count how many hosts were changed.",
        checkSrc: "(sim) => sim.scenario === 'canary-fails' && sim.moment === 3 && sim.skipped === 5",
        successText: "One failed, five skipped: the broken change never reached them.",
      },
    },
  ],
};
