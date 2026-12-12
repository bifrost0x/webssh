import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ALL = ["servers", "browser", "target", "queue"];

export const page = {
  slug: "server-copy",
  scene: join(HERE, "scene.mjs"),
  title: "Copy from server A to server B without downloading",
  about: "WebSSH · server-to-server copies, conflicts and cancelling",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "replace", label: "File exists: replace", defaults: { outcome: 0 } },
    { name: "skip", label: "File exists: skip", defaults: { outcome: 1 } },
    { name: "cancel", label: "Cancel midway", defaults: { outcome: 2 } },
  ],
  controls: [{ id: "moment", label: "Moment", min: 0, max: 3, step: 1, unit: "" }],
  telemetry: [
    { id: "browserMB", label: "OVER YOUR LINE", formatSrc: "(s) => `${s.browserMB} MB`" },
    { id: "queue", label: "QUEUE", formatSrc: "(s) => s.queue || '–'" },
    { id: "target", label: "ON B", formatSrc: "(s) => s.target" },
  ],
  steps: [
    {
      step: 0,
      tab: "The usual way",
      title: "Without WebSSH the file crosses your line twice",
      narration:
        "To move an 800 MB backup between two servers you would download it to your computer and upload it again: 1.6 GB over your own connection, which is usually the slowest link involved.",
      focus: ["down", "up", "browser"],
      reveal: ["servers", "browser", "target"],
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 0 },
      callouts: [{ target: "browser", label: "1.6 GB over your line", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "Drag across",
      title: "Drag it from pane A to pane B; WebSSH streams it across",
      narration:
        "Open both servers side by side in the File Workspace and drag the file across. The WebSSH server reads it from A and writes it to B in chunks, as a background job. Your browser only receives the progress. SFTP, SMB shares and local directories of the WebSSH server work the same way.",
      focus: ["a_in", "b_out", "webssh"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 1 },
      callouts: [{ target: "webssh", label: "Never through your browser", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "Your call",
      title: "Nothing is overwritten without asking, and Cancel is one click",
      narration:
        "Pick a case below. If B already has a backup.tar, WebSSH stops and asks: replace, skip or cancel, and can apply your answer to the rest of a batch. If you cancel, the queue shows Cancelling until the job has really stopped.",
      focus: ["queue", "target"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 2 },
      callouts: [{ target: "queue", label: "One decision, not a guess", place: "top" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "Result",
      title: "B never holds half a file",
      narration:
        "Every file is written to a temporary copy next to the target and renamed over it in one step. Replace swaps the file at once, skip leaves the old one, and a cancelled copy removes its temporary file. One thing to know: the file gets B's default permissions, not A's, so copy private files only into private folders.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { moment: 3 },
      callouts: [],
      tryOut: {
        prompt: "Switch to Cancel midway below and check what is left on server B.",
        checkSrc: "(sim) => sim.outcome === 'cancel' && sim.moment === 3 && sim.queue === 'cancelled'",
        successText: "Cancelled, and B holds no partial backup.tar: the temporary copy was removed.",
      },
    },
  ],
};
