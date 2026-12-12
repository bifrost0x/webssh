// Host-key trust on first use in WebSSH.
//
// Facts (docs/wiki/SSH-Connections-and-Host-Keys.md,
// internal/ssh/client/handshake.go, internal/ssh/hostkey/store.go):
// - On the first terminal connection WebSSH shows the SHA-256 fingerprint,
//   algorithm, host and port before authentication; only Trust and connect
//   saves that exact key for the account and this host and port. No answer
//   within 60 s closes the connection without authenticating or saving.
// - Later connections require the stored key to match.
// - A changed key is refused before authentication and written to the audit
//   log as SSH_HOST_KEY_MISMATCH; a trusted key as SSH_HOST_KEY_TRUSTED.
// - A record is never replaced in place: after the owner confirmed the new
//   fingerprint, the old record is removed (global trust may still apply and
//   is removed by an administrator); the next connection asks again.

export const EVENTS = ["first-contact", "trust", "reconnect", "changed", "removed", "trust-new"];
export const OLD_KEY = "SHA256:4fQx…Ld8";
export const NEW_KEY = "SHA256:9Jm2…Wc1";
export const PROMPT_TIMEOUT_S = 60;

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const legit = p.ownerConfirms != null ? Number(p.ownerConfirms) > 0 : variant !== "intercept";
  const event = clamp(p.event, 0, EVENTS.length - 1, 0);

  let presented = OLD_KEY;
  let saved = [];
  let result = "prompt";
  let authSent = false;
  let audit = null;

  for (let i = 0; i <= event; i++) {
    const e = EVENTS[i];
    authSent = false;
    if (e === "first-contact") {
      presented = OLD_KEY;
      result = "prompt";
      audit = null;
    } else if (e === "trust" || (e === "trust-new" && legit)) {
      saved = [presented];
      result = "connected";
      authSent = true;
      audit = "SSH_HOST_KEY_TRUSTED";
    } else if (e === "reconnect") {
      result = saved.includes(presented) ? "connected" : "refused";
      authSent = result === "connected";
      audit = null;
    } else if (e === "changed" || ((e === "removed" || e === "trust-new") && !legit)) {
      presented = NEW_KEY;
      result = "refused";
      audit = "SSH_HOST_KEY_MISMATCH";
    } else if (e === "removed") {
      saved = [];
      result = "prompt";
      audit = null;
    }
  }

  return {
    event,
    eventName: EVENTS[event],
    legit,
    presented,
    saved,
    savedCount: saved.length,
    match: saved.includes(presented),
    result,
    authSent,
    audit,
    promptTimeoutS: PROMPT_TIMEOUT_S,
  };
}
