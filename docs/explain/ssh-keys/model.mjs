// Where a stored SSH private key lives and what each kind of theft reaches.
//
// Facts:
// - The key list the browser gets holds name, type, fingerprint and public
//   key, never key material (internal/vault/summary.go); there is no route
//   that returns a private key.
// - Stored keys, saved passwords, TOTP and provider secrets are sealed with
//   AES-256-GCM under keys derived from SECRET_KEY and the keyring in
//   DATA_DIR, bound to owner and row (internal/keyring, internal/vault).
// - A key is opened only in the server's memory to log in to a host.
// - A signed-in session can use the account's hosts; protected account
//   changes need action-bound reauthentication.
// - Exports leave out SSH keys, saved passwords and their assignments
//   (internal/vault/portable.go) but keep account authentication data and
//   may contain SECRET_KEY and the keyring material.
// - A running, fully compromised server holding the secret can decrypt
//   everything it stores (docs/wiki/Security-Model-and-Hardening.md).

export const MOMENTS = ["upload", "connect", "theft", "takeaway"];
export const THREATS = ["login", "backup", "server"];
export const ASSETS = ["keys", "passwords", "account", "secret"];

// What a thief gets per asset: "use" (can make WebSSH use it, cannot read
// it), "read" (has it in hand), "maybe" (only when it was persisted in
// DATA_DIR instead of set in the environment) or "none".
const REACH = {
  login: { keys: "use", passwords: "use", account: "none", secret: "none" },
  backup: { keys: "none", passwords: "none", account: "read", secret: "maybe" },
  server: { keys: "read", passwords: "read", account: "read", secret: "read" },
};

const SUMMARY = {
  login: "uses your hosts, cannot copy a key",
  backup: "account data, no keys or passwords",
  server: "everything it stores",
};

const clamp = (v, lo, hi, d) => {
  const n = Number(v);
  return Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : d)));
};

export function simModel(params, variant) {
  const p = params || {};
  const moment = clamp(p.moment, 0, MOMENTS.length - 1, 0);
  const fallback = Math.max(0, THREATS.indexOf(variant));
  const threat = THREATS[clamp(p.threat, 0, THREATS.length - 1, fallback)];
  const showTheft = moment >= 2;
  const reach = showTheft ? REACH[threat] : Object.fromEntries(ASSETS.map((a) => [a, "none"]));

  return {
    moment,
    momentName: MOMENTS[moment],
    threat,
    showTheft,
    uploading: moment === 0,
    connecting: moment === 1,
    keyState: moment === 1 ? "opened in server memory" : "sealed on the server",
    inBrowser: "fingerprint only",
    reach,
    readable: ASSETS.filter((a) => reach[a] === "read"),
    usable: ASSETS.filter((a) => reach[a] === "use"),
    possible: ASSETS.filter((a) => reach[a] === "maybe"),
    keyCopied: reach.keys === "read",
    summary: showTheft ? SUMMARY[threat] : "nothing stolen",
  };
}
