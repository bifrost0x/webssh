// Shared build step of the explainer pages in site/explain/.
//
// The pages are built with the Visualize studio kit (MIT,
// https://github.com/Aaryan1524/Visualize). Point VISUALIZE_DIR at a checkout
// of the commit in VISUALIZE_COMMIT with its dependencies installed
// (npm install --ignore-scripts), then run `node docs/explain/build.mjs`.
//
// The kit compiles telemetry formatters and challenge checks from strings at
// run time. The site allows no 'unsafe-eval', so sealPage() turns every such
// string into a function in the page script and adds a policy that admits
// exactly the inline script and style of the page by hash.

import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const VISUALIZE_COMMIT = "688a864";

const HERE = dirname(fileURLToPath(import.meta.url));
export const ROOT = resolve(HERE, "..", "..");
export const OUT_DIR = join(ROOT, "site", "explain");

function visualizeDir() {
  const dir = process.env.VISUALIZE_DIR;
  if (!dir || !existsSync(join(dir, "src", "studio", "director.mjs"))) {
    throw new Error("Set VISUALIZE_DIR to a checkout of the Visualize studio kit");
  }
  return resolve(dir);
}

const COMPILE = 'const fn = new Function("return (" + src + ");")();';
const LOOKUP = "const fn = Object.hasOwn(STUDIO_FUNCTIONS, src) ? STUDIO_FUNCTIONS[src] : undefined;";

function sha256(text) {
  return createHash("sha256").update(text, "utf8").digest("base64");
}

// Sources of every expression the kit would compile at run time.
function expressionSources(options) {
  const sources = [];
  for (const t of options.telemetry || []) if (t.formatSrc) sources.push(String(t.formatSrc));
  for (const s of options.steps || []) if (s.tryOut?.checkSrc) sources.push(String(s.tryOut.checkSrc));
  return [...new Set(sources)];
}

// The CSP pins exactly one plain inline script and one style; any other tag of
// either kind, in any case or with attributes, fails the build.
function inlineBlocks(page, tag) {
  const blocks = [...page.matchAll(new RegExp(`<${tag}\\b([^>]*)>([\\s\\S]*?)<\\/${tag}\\b[^>]*>`, "gi"))];
  const opening = page.match(new RegExp(`<${tag}\\b`, "gi")) || [];
  if (blocks.length !== 1 || opening.length !== 1 || blocks[0][0].slice(1, tag.length + 1) !== tag || blocks[0][1] !== "") {
    throw new Error(`Expected exactly one plain inline <${tag}>`);
  }
  return [blocks[0][2]];
}

export function sealPage(html, options) {
  if (html.split(COMPILE).length !== 2) throw new Error("Unexpected kit runtime: compile step not found");
  const table = expressionSources(options)
    .map((src) => `  ${JSON.stringify(src)}: (${src}),`)
    .join("\n");
  let page = html.replace(COMPILE, LOOKUP);
  page = page.replace("<script>\n", `<script>\nconst STUDIO_FUNCTIONS = Object.freeze({\n${table}\n});\n`);
  if (/new Function|\beval\(/.test(page)) throw new Error("Page still evaluates code at run time");
  const scripts = inlineBlocks(page, "script");
  const styles = inlineBlocks(page, "style");
  const policy = [
    "default-src 'none'",
    `script-src 'sha256-${sha256(scripts[0])}'`,
    `style-src 'sha256-${sha256(styles[0])}'`,
    "font-src data:",
    "img-src data:",
    "connect-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
  const head = '<meta charset="utf-8">\n';
  if (!page.includes(head)) throw new Error("Unexpected page head");
  return page.replace(
    head,
    `${head}<meta http-equiv="Content-Security-Policy" content="${policy}">\n<meta name="referrer" content="no-referrer">\n`,
  );
}

// The kit only moves a slider when the active variant or step names its
// parameter, so a control without one would show a value the model ignores.
export function assertControlsSeeded(options) {
  for (const control of options.controls || []) {
    const inVariants = (options.variants || []).every((v) => control.id in (v.defaults || {}));
    const inSteps = (options.steps || []).every((s) => control.id in (s.sim || {}));
    if (!inVariants && !inSteps) {
      throw new Error(`Control "${control.id}" has no start value in every variant or every step`);
    }
  }
}

export async function buildPage({ slug, scene, ...options }) {
  assertControlsSeeded(options);
  const vis = visualizeDir();
  const { buildSync } = createRequire(join(vis, "package.json"))("esbuild");
  const { studioPage } = await import(pathToFileURL(join(vis, "src", "studio", "director.mjs")).href);
  const bundle = buildSync({
    entryPoints: [scene],
    bundle: true,
    write: false,
    format: "iife",
    platform: "browser",
    target: ["es2022"],
    minify: true,
    legalComments: "none",
    alias: { "visualize-engine-c": join(vis, "src", "studio", "engine-c.ts") },
  });
  const studio = { ...options, sceneId: slug, hint: "", voice: null, engineBundle: bundle.outputFiles[0].text };
  const html = sealPage(studioPage(studio), studio);
  mkdirSync(OUT_DIR, { recursive: true });
  const out = join(OUT_DIR, `${slug}.html`);
  writeFileSync(out, html);
  console.log(`Built ${out} (${(Buffer.byteLength(html) / 1024).toFixed(1)} KB)`);
  return out;
}
