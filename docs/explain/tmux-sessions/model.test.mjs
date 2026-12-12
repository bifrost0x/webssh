import assert from "node:assert/strict";
import test from "node:test";
import { EVENTS, simModel } from "./model.mjs";

const at = (name, variant) => simModel({ event: EVENTS.indexOf(name) }, variant);

test("detach closes the tab and the SSH connection, tmux keeps the job", () => {
  const s = at("close-detach", "tmux");
  assert.deepEqual([s.tab, s.ssh, s.session, s.job, s.offered, s.asked], [false, false, true, true, true, true]);
});

test("resuming attaches the same tmux session with the job still running", () => {
  const s = at("resume", "tmux");
  assert.deepEqual([s.tab, s.ssh, s.session, s.job, s.offered], [true, true, true, true, false]);
  assert.equal(s.connections, 2);
  assert.equal(s.lost, 0);
});

test("End tmux ends the session and the job on the host", () => {
  const s = at("close-end", "tmux");
  assert.deepEqual([s.session, s.job, s.lost], [false, false, 1]);
});

test("without tmux closing the tab ends the shell and its job", () => {
  const closed = at("close-detach", "plain");
  assert.deepEqual([closed.session, closed.job, closed.offered, closed.asked, closed.lost], [false, false, false, false, 1]);
  const resumed = at("resume", "plain");
  assert.deepEqual([resumed.session, resumed.job], [true, false]);
});

test("out-of-range input falls back to valid states", () => {
  assert.equal(simModel({ event: 99 }, "tmux").eventName, "close-end");
  assert.equal(simModel({}, "tmux").eventName, "connect");
});
