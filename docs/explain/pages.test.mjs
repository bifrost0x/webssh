import assert from "node:assert/strict";
import test from "node:test";
import { assertControlsSeeded } from "./kit.mjs";
import { pages } from "./pages.mjs";

test("every slider starts at a value the model uses", () => {
  for (const page of pages) assert.doesNotThrow(() => assertControlsSeeded(page), page.slug);
});

test("a slider without a start value fails the build", () => {
  const [first] = pages;
  const page = { ...first, steps: first.steps.map((s) => ({ ...s, sim: {} })) };
  assert.throws(() => assertControlsSeeded(page), /moment/);
});

test("steps never override what a variant chooses", () => {
  for (const page of pages) {
    const variantKeys = new Set(page.variants.flatMap((v) => Object.keys(v.defaults)));
    for (const step of page.steps) {
      for (const key of Object.keys(step.sim)) assert.ok(!variantKeys.has(key), `${page.slug} step ${step.step} sets ${key}`);
    }
  }
});

test("every variant leads to a different result in the model", async () => {
  for (const page of pages) {
    const { simModel } = await import(`./${page.slug}/model.mjs`);
    const last = page.steps.at(-1).sim;
    const results = page.variants.map((v) => JSON.stringify(simModel({ ...last, ...v.defaults }, v.name)));
    assert.equal(new Set(results).size, results.length, page.slug);
  }
});

test("the last step's challenge is reachable with one of the variants", async () => {
  for (const page of pages) {
    const { simModel } = await import(`./${page.slug}/model.mjs`);
    const last = page.steps.at(-1);
    const check = new Function(`return (${last.tryOut.checkSrc});`)();
    const solved = page.variants.some((v) => check(simModel({ ...last.sim, ...v.defaults }, v.name)));
    assert.ok(solved, page.slug);
  }
});
