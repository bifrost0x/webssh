// A scheduled workflow on several hosts at night.
//
// Facts (docs/wiki/Automation.md, internal/automation):
// - A schedule runs only after you reviewed the exact commands and hosts,
//   confirmed the host count and your identity; it is a durable, scoped
//   approval that later changes to workflow, hosts or credentials revoke.
// - With Stop on error (the default, runbook.go defaultStopFlag) the first
//   host runs alone as the canary; only when it succeeds do the others
//   start, at most AUTOMATION_MAX_PARALLEL_HOSTS (default 4) at a time.
//   When the canary fails, no other host starts and they are skipped.
// - A host that runs WebSSH itself runs last and alone.
// - Steps are detached: a step keeps running on the host when WebSSH
//   restarts, and WebSSH collects its exit status afterwards. The host and
//   the run are then reported as unknown with the note that WebSSH
//   restarted during the run, never as a guessed success.
// - Failed runs of the last day appear under Needs attention on Overview.

export const MOMENTS = ["approve", "canary", "rest", "morning"];
export const SCENARIOS = ["green", "canary-fails", "webssh-restarts"];
export const HOSTS = ["web-1", "web-2", "db-1", "db-2", "nas", "docker-1"];
export const PARALLEL = 4;
const CANARY = "web-1";
const SELF = "docker-1";

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const moment = clamp(p.moment, 0, MOMENTS.length - 1, 0);
  const fallback = Math.max(0, SCENARIOS.indexOf(variant));
  const scenario = SCENARIOS[clamp(p.scenario, 0, SCENARIOS.length - 1, fallback)];
  const canaryFails = scenario === "canary-fails";
  const restarts = scenario === "webssh-restarts";

  const status = {};
  for (const h of HOSTS) status[h] = "waiting";

  if (moment >= 1) status[CANARY] = canaryFails ? "failed" : "succeeded";
  if (moment >= 2) {
    for (const h of HOSTS) {
      if (h === CANARY) continue;
      if (canaryFails) status[h] = "skipped";
      else if (h === SELF) status[h] = restarts ? "running, WebSSH restarts" : "running last";
      else status[h] = "succeeded";
    }
  }
  if (moment >= 3 && !canaryFails) {
    status[SELF] = restarts ? "collected after restart" : "succeeded";
  }

  const count = (s) => HOSTS.filter((h) => status[h] === s).length;
  const othersStarted = HOSTS.some((h) => h !== CANARY && h !== SELF && status[h] === "succeeded");
  let run = "approved";
  if (moment === 1 || moment === 2) run = moment === 2 && canaryFails ? "stopped: canary failed" : "running";
  if (moment === 3) run = canaryFails ? "failed" : restarts ? "unknown: WebSSH restarted during the run" : "succeeded";

  return {
    moment,
    momentName: MOMENTS[moment],
    scenario,
    hosts: HOSTS.map((h) => ({ name: h, status: status[h], canary: h === CANARY, self: h === SELF })),
    succeeded: count("succeeded"),
    failed: count("failed"),
    skipped: count("skipped"),
    collected: count("collected after restart"),
    othersStarted,
    parallel: PARALLEL,
    run,
    needsAttention: moment === 3 && canaryFails,
  };
}
