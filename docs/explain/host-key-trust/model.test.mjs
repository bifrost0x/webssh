import assert from "node:assert/strict";
import test from "node:test";
import { EVENTS, NEW_KEY, OLD_KEY, simModel } from "./model.mjs";

const at = (name, variant = "rotation") => simModel({ event: EVENTS.indexOf(name) }, variant);

test("the first contact saves nothing and sends no credentials", () => {
  const s = at("first-contact");
  assert.deepEqual([s.result, s.savedCount, s.authSent], ["prompt", 0, false]);
});

test("trusting saves exactly the presented key", () => {
  const s = at("trust");
  assert.deepEqual(s.saved, [OLD_KEY]);
  assert.equal(s.audit, "SSH_HOST_KEY_TRUSTED");
  assert.equal(s.authSent, true);
});

test("a matching key connects again", () => {
  const s = at("reconnect");
  assert.equal(s.match, true);
  assert.equal(s.result, "connected");
});

test("a changed key is refused before authentication", () => {
  for (const variant of ["rotation", "intercept"]) {
    const s = at("changed", variant);
    assert.deepEqual([s.presented, s.result, s.authSent, s.audit], [NEW_KEY, "refused", false, "SSH_HOST_KEY_MISMATCH"]);
    assert.deepEqual(s.saved, [OLD_KEY]);
  }
});

test("after a confirmed rotation the old record is removed and the prompt asks again", () => {
  const removed = at("removed", "rotation");
  assert.deepEqual([removed.saved, removed.result, removed.authSent], [[], "prompt", false]);
  const trusted = at("trust-new", "rotation");
  assert.deepEqual([trusted.saved, trusted.result, trusted.audit], [[NEW_KEY], "connected", "SSH_HOST_KEY_TRUSTED"]);
});

test("without confirmation nothing changes and nothing is sent", () => {
  for (const name of ["removed", "trust-new"]) {
    const s = at(name, "intercept");
    assert.deepEqual([s.saved, s.result, s.authSent], [[OLD_KEY], "refused", false]);
  }
});
