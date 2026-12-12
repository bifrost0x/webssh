// Closing, detaching and resuming a terminal tab, with and without tmux.
//
// Facts (docs/wiki/Terminal-and-Persistent-tmux-Sessions.md,
// static/js/session-manager.js, internal/terminal/tmux_end.go):
// - Closing the tab of a connected tmux session asks: Detach (keeps
//   running) or End tmux; Remember my choice stores the answer.
// - Detach ends the SSH connection of WebSSH; tmux and its programs keep
//   running on the host and the session is offered under Continue working.
// - Reconnecting attaches the same tmux session (prefix webssh).
// - End tmux ends the tmux session on the host.
// - Without tmux, closing the tab ends the shell and the program in it.

export const EVENTS = ["connect", "job", "close-detach", "resume", "close-end"];

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const tmux = variant !== "plain";
  const event = clamp(p.event, 0, EVENTS.length - 1, 0);

  let tab = false;
  let ssh = false;
  let session = false; // tmux session, or the plain shell
  let job = false;
  let offered = false;
  let asked = false;
  let connections = 0;
  let lost = 0; // programs ended by closing a tab

  for (let i = 0; i <= event; i++) {
    const e = EVENTS[i];
    if (e === "connect") {
      tab = ssh = session = true;
      connections += 1;
    } else if (e === "job") {
      job = true;
    } else if (e === "close-detach" || e === "close-end") {
      asked = tmux;
      tab = ssh = false;
      if (!tmux || e === "close-end") {
        if (job) lost += 1;
        session = job = false;
        offered = false;
      } else {
        offered = true;
      }
    } else if (e === "resume") {
      tab = ssh = true;
      connections += 1;
      if (!session) session = true; // without tmux a new, empty shell
      offered = false;
      asked = false;
    }
  }

  return {
    event,
    eventName: EVENTS[event],
    tmux,
    tab,
    ssh,
    session,
    job,
    offered,
    asked,
    connections,
    lost,
  };
}
