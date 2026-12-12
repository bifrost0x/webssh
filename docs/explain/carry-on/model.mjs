// A terminal that outlives the laptop it was opened on.
//
// Facts:
// - The SSH connection belongs to the WebSSH server, not to the browser tab.
//   A tab that closes or loses its connection detaches; the terminal keeps
//   running without a browser for SESSION_DETACHED_TIMEOUT_SECONDS
//   (default one day) (docs/wiki/Terminal-and-Persistent-tmux-Sessions.md).
// - Every new connection of the same account receives the running
//   terminals and reattaches them as tabs, with the recent output replayed
//   (internal/terminal/manager.go Restorable, internal/terminal/config.go
//   ReplayBytes, static/js/realtime-shim.js).
// - Signing out or a restart of WebSSH ends WebSSH's SSH connections. With
//   tmux the shell keeps running on the host and every device of the account
//   is offered a reconnect tab (internal/terminal/tmux_end.go Persistent);
//   without tmux the shell ends with the program in it.

export const MOMENTS = ["work", "closed", "phone", "restart"];
export const DETACHED_HOURS = 24;

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const moment = clamp(p.moment, 0, MOMENTS.length - 1, 0);
  const tmux = p.tmux != null ? Number(p.tmux) > 0 : variant !== "plain";
  const restarted = moment === 3;

  const laptop = moment === 0 ? "attached" : "closed";
  const phone = moment === 2 ? "attached" : restarted && tmux ? "reconnect offered" : moment === 3 ? "nothing to resume" : "not signed in";
  const terminal = restarted ? "gone" : moment === 1 ? "running, no tab" : "running";
  const shell = restarted && !tmux ? "ended" : tmux ? "running in tmux" : "running";

  return {
    moment,
    momentName: MOMENTS[moment],
    tmux,
    laptop,
    phone,
    terminal,
    shell,
    jobRunning: shell !== "ended",
    replay: moment === 2,
    detachedHours: DETACHED_HOURS,
  };
}
