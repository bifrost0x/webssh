import assert from "node:assert/strict";
import test from "node:test";
import { simModel } from "./model.mjs";

test("the browser only ever holds the fingerprint", () => {
  for (const threat of [0, 1, 2]) {
    for (let moment = 0; moment < 4; moment++) {
      assert.equal(simModel({ moment, threat }).inBrowser, "fingerprint only");
    }
  }
});

test("the key is opened only while connecting", () => {
  assert.equal(simModel({ moment: 0 }).keyState, "sealed on the server");
  assert.equal(simModel({ moment: 1 }).keyState, "opened in server memory");
  assert.equal(simModel({ moment: 2 }).keyState, "sealed on the server");
});

test("a stolen login can use the hosts but cannot copy a key", () => {
  const s = simModel({ moment: 2, threat: 0 });
  assert.deepEqual(s.usable, ["keys", "passwords"]);
  assert.deepEqual(s.readable, []);
  assert.equal(s.keyCopied, false);
});

test("a stolen backup holds no keys or passwords but account data", () => {
  const s = simModel({ moment: 2, threat: 1 });
  assert.equal(s.reach.keys, "none");
  assert.equal(s.reach.passwords, "none");
  assert.deepEqual(s.readable, ["account"]);
  assert.deepEqual(s.possible, ["secret"]);
});

test("a taken-over server can open everything", () => {
  const s = simModel({ moment: 2, threat: 2 });
  assert.deepEqual(s.readable, ["keys", "passwords", "account", "secret"]);
  assert.equal(s.keyCopied, true);
});

test("nothing is reached before the theft step and the variant picks the threat", () => {
  assert.deepEqual(simModel({ moment: 1, threat: 2 }).readable, []);
  assert.deepEqual(simModel({ moment: 1, threat: 1 }).possible, []);
  assert.equal(simModel({ moment: 2 }, "backup").threat, "backup");
});
