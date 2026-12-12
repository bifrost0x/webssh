import assert from "node:assert/strict";
import test from "node:test";
import { ACK_TIMEOUT_S, MAX_TICK, WINDOW_KIB, simModel } from "./model.mjs";

test("unacknowledged output never exceeds the window", () => {
  for (const variant of ["busy", "slow"]) {
    for (let tick = 0; tick <= MAX_TICK; tick++) {
      for (const hostRate of [16, 64, 128, 256]) {
        for (const stallAt of [3, 99]) {
          const s = simModel({ tick, hostRate, stallAt }, variant);
          assert.ok(s.peakKiB >= 0 && s.peakKiB <= WINDOW_KIB, JSON.stringify(s));
          assert.equal(s.sentKiB - s.ackedKiB, s.inflightKiB);
        }
      }
    }
  }
});

test("a busy tab slows the shell to its own pace without being detached", () => {
  for (let tick = 8; tick <= MAX_TICK; tick++) {
    const s = simModel({ tick }, "busy");
    assert.equal(s.hostState, "paused");
    assert.equal(s.lastSentKiB, 64);
    assert.equal(s.peakKiB, WINDOW_KIB);
    assert.ok(s.oldestAgeS < ACK_TIMEOUT_S);
  }
});

test("a fast tab keeps up and the shell is read at full speed", () => {
  const s = simModel({ tick: 9, tabRate: 192 }, "busy");
  assert.equal(s.hostState, "reading");
  assert.equal(s.inflightKiB, 0);
});

test("a frozen tab is detached once its oldest frame is 10 s old", () => {
  assert.equal(simModel({ tick: 11, stallAt: 3 }, "busy").detached, false);
  const s = simModel({ tick: 12, stallAt: 3 }, "busy");
  assert.equal(s.detached, true);
  assert.equal(s.oldestAgeS, ACK_TIMEOUT_S);
});

test("a tab that acknowledges too slowly is detached too", () => {
  const s = simModel({ tick: MAX_TICK }, "slow");
  assert.equal(s.detached, true);
  assert.ok(s.ackedKiB > 0);
});

test("defaults are valid numbers at rest", () => {
  const s = simModel({}, "busy");
  for (const k of ["inflightKiB", "sentKiB", "ackedKiB", "slotsUsed", "oldestAgeS"]) assert.equal(s[k], 0);
  assert.equal(s.hostState, "idle");
});
