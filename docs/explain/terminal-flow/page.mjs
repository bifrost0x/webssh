import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const PATH = ["path"];
const ALL = ["path", "window"];

export const page = {
  slug: "terminal-flow",
  scene: join(HERE, "scene.mjs"),
  title: "How terminal output reaches your browser",
  about: "WebSSH · flow control from host to tab",
  themeDefault: "dark",
  modelSrc: readFileSync(join(HERE, "model.mjs"), "utf8"),
  variants: [
    { name: "busy", label: "Busy tab (64 KiB/s)", defaults: { hostRate: 128, tabRate: 64 } },
    { name: "slow", label: "Slow tab (32 KiB/s)", defaults: { hostRate: 128, tabRate: 32 } },
  ],
  controls: [
    { id: "tick", label: "Seconds", min: 0, max: 16, step: 1, unit: " s" },
    { id: "hostRate", label: "Host prints", min: 16, max: 256, step: 16, unit: " KiB/s" },
    { id: "tabRate", label: "Tab writes", min: 0, max: 256, step: 16, unit: " KiB/s" },
  ],
  telemetry: [
    { id: "peakKiB", label: "UNACKED", formatSrc: "(s) => `${s.peakKiB}/${s.windowKiB} KiB`" },
    { id: "hostState", label: "SHELL", formatSrc: "(s) => s.hostState === 'paused' ? 'waits' : s.hostState === 'detached' ? 'keeps running' : s.hostState" },
    { id: "oldestAgeS", label: "OLDEST", formatSrc: "(s) => s.detached ? 'detached' : `${s.oldestAgeS} s`" },
  ],
  steps: [
    {
      step: 0,
      tab: "The path",
      title: "The browser never talks to the SSH host",
      narration:
        "A terminal in the browser talks only to WebSSH. WebSSH checks the signed-in account and its permissions, then opens the SSH connection to the host itself. The host never sees the browser.",
      focus: ["browser", "webssh", "host"],
      reveal: PATH,
      camera: { preset: "path", zoom: 1.04 },
      sim: { tick: 0 },
      callouts: [{ target: "webssh", label: "Opens the SSH connection", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 1,
      tab: "One socket",
      title: "One WebSocket per browser tab carries keys and output",
      narration:
        "Each browser tab opens one WebSocket to the path /ws with the subprotocol webssh.v1, shared by all its terminals. Keystrokes go up, terminal output comes down as numbered frames.",
      focus: ["browser", "ws_in", "ws_out"],
      reveal: PATH,
      camera: { preset: "path", zoom: 1.04 },
      sim: { tick: 1 },
      callouts: [{ target: "browser", label: "/ws · webssh.v1", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 2,
      tab: "Frames & acks",
      title: "Output is acknowledged once it is on screen",
      narration:
        "WebSSH reads the shell in chunks of up to 32 KiB and sends them as frames. The tab acknowledges output once the terminal has written it. Until then it counts against the window below.",
      focus: ["window", "ws_out", "ws_in"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { tick: 2 },
      callouts: [{ target: "window", label: "Sent, not yet on screen", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 3,
      tab: "Full window",
      title: "At 512 KiB WebSSH stops reading the shell",
      narration:
        "When a program prints faster than the tab can draw, unacknowledged output grows. At 512 KiB for the browser connection WebSSH stops reading the shell. Nothing piles up in server memory.",
      focus: ["window", "webssh"],
      reveal: ALL,
      camera: { preset: "window", zoom: 1.04 },
      sim: { tick: 8 },
      callouts: [{ target: "window", label: "Window full, shell not read", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 4,
      tab: "Backpressure",
      title: "The host program waits at the pace of the tab",
      narration:
        "Because WebSSH no longer reads, the SSH channel fills and the program on the host waits. Output now flows as fast as the tab acknowledges it, here 64 KiB per second. No output is older than ten seconds, so the tab stays attached.",
      focus: ["host", "ssh_out", "webssh"],
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { tick: 12 },
      callouts: [{ target: "host", label: "Program waits", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 5,
      tab: "Frozen tab",
      title: "A terminal whose oldest output stays unacknowledged is detached",
      narration:
        "Here the tab stops answering after three seconds. Once the oldest unacknowledged output is ten seconds old, WebSSH detaches that terminal instead of letting it block others. The session keeps running. When the tab answers again, the terminal attaches with a replay of up to 500 KiB of recent output.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { tick: 14, stallAt: 3 },
      callouts: [{ target: "window", label: "Oldest output 10 s old", place: "bottom" }],
      tryOut: null,
    },
    {
      step: 6,
      tab: "Slow tab",
      title: "Too slow is also too old",
      narration:
        "A tab that keeps acknowledging, but slower than the window drains, ends the same way: 512 KiB at 32 KiB per second takes sixteen seconds, so the oldest output passes ten seconds. Try it with the Slow tab preset.",
      focus: null,
      reveal: ALL,
      camera: { preset: "overview", zoom: 1.0 },
      sim: { tick: 16 },
      callouts: [],
      tryOut: {
        prompt: "Switch to Slow tab (32 KiB/s) below. The tab still acknowledges, yet its oldest output reaches 10 seconds.",
        checkSrc: "(sim) => sim.tabRate <= 32 && sim.ackedKiB > 0 && sim.detached === true",
        successText: "Detached although the tab kept acknowledging: its oldest output was 10 seconds old.",
      },
    },
  ],
};
