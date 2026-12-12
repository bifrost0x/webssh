// Copying a file from one server to another through WebSSH.
//
// Facts (docs/wiki/SFTP-File-Workspace-and-Transfers.md):
// - Server-to-server copies run as a background job on the WebSSH server;
//   the file is streamed from the source into the destination in chunks
//   (internal/transfer/copy.go), so it never passes through the browser.
// - Copies start with a no-overwrite policy. If the destination exists the
//   workspace asks: replace, skip or cancel, also for the rest of a batch.
// - Every file is written to a temporary file beside the target and
//   renamed over it in one step (files.StrategyAtomic); an interrupted
//   write removes the temporary file, so the target never holds half a
//   file. Without atomic rename the existing file stays untouched.
// - Cancel is one request; the queue shows Cancelling until the job ends.
// - The source's file mode is not carried over: the new file gets the
//   destination's default permissions.
// - MAX_ZIP_DOWNLOAD_SIZE (default 5 GiB) bounds one host-to-host copy.

export const MOMENTS = ["classic", "direct", "decision", "result"];
export const OUTCOMES = ["replace", "skip", "cancel"];
export const FILE_MB = 800;

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const moment = clamp(p.moment, 0, MOMENTS.length - 1, 0);
  const fallback = Math.max(0, OUTCOMES.indexOf(variant));
  const outcome = OUTCOMES[clamp(p.outcome, 0, OUTCOMES.length - 1, fallback)];
  const classic = moment === 0;

  let queue = "";
  let progress = 0;
  let target = outcome === "cancel" ? "no file yet" : "older version";
  if (moment === 1) {
    queue = "copying";
    progress = outcome === "cancel" ? 40 : 100;
  } else if (moment === 2) {
    queue = outcome === "cancel" ? "cancelling" : "asks: replace, skip or cancel";
    progress = outcome === "cancel" ? 40 : 100;
  } else if (moment === 3) {
    queue = { replace: "replaced", skip: "skipped", cancel: "cancelled" }[outcome];
    progress = outcome === "cancel" ? 40 : 100;
    target = {
      replace: "new, swapped in",
      skip: "older version kept",
      cancel: "no partial file",
    }[outcome];
  }

  return {
    moment,
    momentName: MOMENTS[moment],
    outcome,
    classic,
    // Megabytes that cross the browser's own line.
    browserMB: classic ? 2 * FILE_MB : 0,
    streaming: moment === 1 || (moment === 2 && outcome === "cancel"),
    queue,
    progress,
    target,
    asking: moment === 2 && outcome !== "cancel",
    modeKept: false,
  };
}
