import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ALL = ["path", "resume", "onhost"];

export const page = {
  slug: "tmux-sessions",
  scene: join(HERE, "scene.mjs"),
  title: "Detach, end and resume a tmux session",
  about: "WebSSH · what closing a terminal tab does on the host",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "tmux", label: "With tmux", defaults: {} },
    { name: "plain", label: "Plain shell", defaults: {} },
  ],
  controls: [{ id: "event", label: "Event", min: 0, max: 4, step: 1, unit: "" }],
  telemetry: [
    { id: "tab", label: "TAB", formatSrc: "(s) => s.tab ? 'open' : 'closed'" },
    { id: "ssh", label: "SSH", formatSrc: "(s) => s.ssh ? 'connected' : 'closed'" },
    { id: "session", label: "ON HOST", formatSrc: "(s) => s.session ? (s.tmux ? 'tmux runs' : 'shell runs') : 'ended'" },
    { id: "job", label: "JOB", formatSrc: "(s) => s.job ? 'running' : s.lost > 0 ? 'ended' : 'none'" },
  ],
  steps: [
    {
      step: 0,
      tab: "Connect",
      title: "A tmux session lives on the host",
      narration:
        "With tmux selected for a connection, WebSSH starts or reattaches a tmux session on the host, named with the prefix webssh, and the shell runs inside it. Switch to Plain shell to compare: then the shell belongs to the SSH connection of WebSSH.",
      focus: ["host", "onhost"],
      reveal: ["path", "onhost"],
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 0 },
      callouts: [{ target: "onhost", label: "What runs on the host", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "Long job",
      title: "A long job runs inside tmux",
      narration:
        "You start a long job, here build.sh. It runs on the host, inside tmux or directly in the plain shell, while its output reaches the tab over SSH and the WebSocket.",
      focus: ["onhost", "ws", "ssh"],
      reveal: ["path", "onhost"],
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 1 },
      callouts: [{ target: "onhost", label: "build.sh", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "Detach",
      title: "Detach closes the tab and leaves tmux running",
      narration:
        "With tmux, closing the tab asks what to do, unless a choice is remembered. Choosing Detach (keeps running) closes the tab and the SSH connection of WebSSH; tmux and the job keep running on the host. A plain shell has nothing to detach: closing the tab ends the shell and build.sh.",
      focus: ["browser", "webssh", "onhost"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 2 },
      callouts: [{ target: "onhost", label: "What stays on the host", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "Resume",
      title: "Continue working attaches the same session",
      narration:
        "A detached tmux session waits under Continue working on the Overview, and after a reload as a reconnect tab. Reconnecting opens a new SSH connection and attaches the same tmux session, with the job and its history. With a plain shell a new connection starts an empty shell.",
      focus: ["resume", "webssh", "onhost"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 3 },
      callouts: [{ target: "resume", label: "Resume", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 4,
      tab: "End tmux",
      title: "End tmux stops the session on the host",
      narration:
        "End tmux closes the tab and ends the tmux session on the host, together with the job. Remember my choice stores the answer for the account and skips the question next time; Settings changes it again.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { event: 4 },
      callouts: [{ target: "onhost", label: "Ends on the host", place: "bottom" }],
      tryOut: {
        prompt: "Switch to Plain shell below and open Tune: move Event to 3. Without tmux the job did not survive the closed tab.",
        checkSrc: "(sim) => sim.tmux === false && sim.event === 3 && sim.job === false && sim.lost === 1",
        successText: "Without tmux the closed tab ended the shell and build.sh. Reconnecting opens a new, empty shell.",
      },
    },
  ],
};
