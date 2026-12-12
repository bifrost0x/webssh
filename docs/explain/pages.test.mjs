import assert from "node:assert/strict";
import test from "node:test";
import { assertControlsSeeded } from "./kit.mjs";
import { page as hostKeyTrust } from "./host-key-trust/page.mjs";
import { page as terminalFlow } from "./terminal-flow/page.mjs";
import { simModel as terminalFlowModel } from "./terminal-flow/model.mjs";
import { page as tmuxSessions } from "./tmux-sessions/page.mjs";

test("every slider starts at a value the model uses", () => {
  for (const page of [terminalFlow, tmuxSessions, hostKeyTrust]) assert.doesNotThrow(() => assertControlsSeeded(page), page.slug);
});

test("a slider without a start value fails the build", () => {
  const page = { ...terminalFlow, variants: terminalFlow.variants.map((v) => ({ ...v, defaults: { tabRate: v.defaults.tabRate } })) };
  assert.throws(() => assertControlsSeeded(page), /hostRate/);
});

test("terminal flow variants seed the model's host rate", () => {
  for (const variant of terminalFlow.variants) {
    assert.equal(variant.defaults.hostRate, terminalFlowModel({}, variant.name).hostRate);
  }
});
