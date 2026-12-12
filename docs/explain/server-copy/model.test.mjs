import assert from "node:assert/strict";
import test from "node:test";
import { FILE_MB, simModel } from "./model.mjs";

test("only the classic way sends the file over the browser's line, twice", () => {
  assert.equal(simModel({ moment: 0 }).browserMB, 2 * FILE_MB);
  for (let moment = 1; moment < 4; moment++) {
    for (const outcome of [0, 1, 2]) assert.equal(simModel({ moment, outcome }).browserMB, 0);
  }
});

test("an existing target is never overwritten without asking", () => {
  for (const outcome of [0, 1]) {
    const s = simModel({ moment: 2, outcome });
    assert.equal(s.asking, true);
    assert.equal(s.target, "older version");
  }
});

test("replace swaps the file in one step, skip keeps the old one", () => {
  assert.equal(simModel({ moment: 3, outcome: 0 }).target, "new, swapped in");
  assert.equal(simModel({ moment: 3, outcome: 1 }).target, "older version kept");
});

test("cancel leaves no partial file behind", () => {
  assert.equal(simModel({ moment: 2, outcome: 2 }).queue, "cancelling");
  const s = simModel({ moment: 3, outcome: 2 });
  assert.equal(s.queue, "cancelled");
  assert.equal(s.target, "no partial file");
});

test("the variant picks the outcome and the file mode is never carried over", () => {
  assert.equal(simModel({ moment: 3 }, "skip").outcome, "skip");
  assert.equal(simModel({ moment: 3, outcome: 0 }).modeKept, false);
});
