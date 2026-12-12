// Terminal output flow control of WebSSH, one second per tick.
//
// Facts (internal/terminal/flow.go, config.go):
// - Output that was sent but not yet acknowledged is bounded per browser
//   connection (SSH_OUTPUT_MAX_UNACKED_BYTES_PER_SOCKET, 512 KiB by
//   default); each browser tab uses one connection for all its terminals.
// - The browser acknowledges output once xterm has written it.
// - When the bound is reached WebSSH stops reading the shell, so the SSH
//   window fills and the host program waits.
// - When the oldest unacknowledged frame is older than 10 s
//   (SSH_OUTPUT_ACK_TIMEOUT_SECONDS), the terminal stream is detached; the
//   session keeps running and the terminal attaches again with a replay of
//   up to 500 KiB (512000 bytes) of recent output.

export const WINDOW_KIB = 512;
export const ACK_TIMEOUT_S = 10;
export const REPLAY_KIB = 500;
export const MAX_TICK = 16;

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const defaultTab = variant === "slow" ? 32 : 64;
  const hostRate = clamp(p.hostRate, 16, 256, 128);
  const tabRate = clamp(p.tabRate, 0, 256, defaultTab);
  const tick = clamp(p.tick, 0, MAX_TICK, 0);
  // From this second on the tab stops acknowledging (a frozen tab).
  const stallAt = clamp(p.stallAt, 0, MAX_TICK + 1, MAX_TICK + 1);

  const pending = []; // [sentAtTick, KiB] oldest first
  let inflight = 0;
  let peak = 0;
  let sent = 0;
  let acked = 0;
  let detached = false;
  let detachedAt = null;
  let lastSent = 0;
  let lastAck = 0;
  let oldestAge = 0;

  for (let i = 1; i <= tick && !detached; i++) {
    lastSent = Math.min(hostRate, WINDOW_KIB - inflight);
    if (lastSent > 0) pending.push([i, lastSent]);
    inflight += lastSent;
    sent += lastSent;
    peak = inflight;
    let budget = i >= stallAt ? 0 : Math.min(tabRate, inflight);
    lastAck = budget;
    while (budget > 0 && pending.length) {
      const take = Math.min(budget, pending[0][1]);
      pending[0][1] -= take;
      budget -= take;
      if (pending[0][1] === 0) pending.shift();
    }
    inflight -= lastAck;
    acked += lastAck;
    oldestAge = pending.length ? i - pending[0][0] : 0;
    if (oldestAge >= ACK_TIMEOUT_S) {
      detached = true;
      detachedAt = i;
    }
  }

  const windowLimited = tick > 0 && lastSent < hostRate;
  return {
    tick,
    hostRate,
    tabRate,
    stalled: tick >= stallAt,
    windowKiB: WINDOW_KIB,
    inflightKiB: inflight,
    peakKiB: peak,
    slotsUsed: Math.ceil(peak / 64),
    sentKiB: sent,
    ackedKiB: acked,
    lastSentKiB: lastSent,
    lastAckKiB: lastAck,
    oldestAgeS: oldestAge,
    full: windowLimited,
    hostState: detached ? "detached" : windowLimited ? "paused" : tick > 0 ? "reading" : "idle",
    detached,
    detachedAt,
    replayKiB: REPLAY_KIB,
  };
}
