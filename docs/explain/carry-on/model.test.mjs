import assert from "node:assert/strict";
import test from "node:test";
import { simModel } from "./model.mjs";

test("closing the laptop leaves the terminal running on WebSSH", () => {
  for (const tmux of [0, 1]) {
    const s = simModel({ moment: 1, tmux });
    assert.equal(s.laptop, "closed");
    assert.equal(s.terminal, "running, no tab");
    assert.equal(s.jobRunning, true);
  }
});

test("the phone picks up the same terminal with its recent output", () => {
  const s = simModel({ moment: 2, tmux: 0 });
  assert.equal(s.phone, "attached");
  assert.equal(s.terminal, "running");
  assert.equal(s.replay, true);
});

test("after a restart only tmux keeps the shell", () => {
  const withTmux = simModel({ moment: 3, tmux: 1 });
  assert.equal(withTmux.terminal, "gone");
  assert.equal(withTmux.shell, "running in tmux");
  assert.equal(withTmux.phone, "reconnect offered");

  const plain = simModel({ moment: 3, tmux: 0 });
  assert.equal(plain.shell, "ended");
  assert.equal(plain.jobRunning, false);
  assert.equal(plain.phone, "nothing to resume");
});

test("the variant decides tmux when the parameter is missing", () => {
  assert.equal(simModel({ moment: 3 }, "plain").tmux, false);
  assert.equal(simModel({ moment: 3 }, "tmux").tmux, true);
});
