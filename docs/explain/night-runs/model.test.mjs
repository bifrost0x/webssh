import assert from "node:assert/strict";
import test from "node:test";
import { HOSTS, PARALLEL, simModel } from "./model.mjs";

const statusOf = (s, name) => s.hosts.find((h) => h.name === name).status;

test("nothing runs before the schedule fires", () => {
  const s = simModel({ moment: 0, scenario: 0 });
  assert.ok(s.hosts.every((h) => h.status === "waiting"));
  assert.equal(s.run, "approved");
});

test("the canary runs alone before any other host", () => {
  for (const scenario of [0, 1, 2]) {
    const s = simModel({ moment: 1, scenario });
    assert.equal(s.othersStarted, false);
    assert.ok(s.hosts.filter((h) => !h.canary).every((h) => h.status === "waiting"));
  }
});

test("a failing canary keeps every other host from starting", () => {
  const s = simModel({ moment: 3, scenario: 1 });
  assert.equal(s.failed, 1);
  assert.equal(s.skipped, HOSTS.length - 1);
  assert.equal(s.needsAttention, true);
  assert.equal(simModel({ moment: 2, scenario: 1 }).run, "stopped: canary failed");
});

test("the others run at most four at a time and the WebSSH host comes last", () => {
  const s = simModel({ moment: 2, scenario: 0 });
  const middle = s.hosts.filter((h) => !h.canary && !h.self);
  assert.ok(middle.length <= PARALLEL);
  assert.equal(statusOf(s, "docker-1"), "running last");
  assert.equal(simModel({ moment: 3, scenario: 0 }).run, "succeeded");
});

test("a restart of WebSSH is reported as unknown, not as success", () => {
  const s = simModel({ moment: 3, scenario: 2 });
  assert.equal(statusOf(s, "docker-1"), "collected after restart");
  assert.match(s.run, /^unknown/);
  assert.equal(s.needsAttention, false);
});

test("the variant picks the scenario", () => {
  assert.equal(simModel({ moment: 3 }, "canary-fails").scenario, "canary-fails");
});
