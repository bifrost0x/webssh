#!/usr/bin/env node
// Builds the explainer pages into site/explain/. See kit.mjs for the setup.
//
//   VISUALIZE_DIR=/path/to/visualize node docs/explain/build.mjs [slug ...]

import { buildPage } from "./kit.mjs";
import { page as terminalFlow } from "./terminal-flow/page.mjs";
import { page as tmuxSessions } from "./tmux-sessions/page.mjs";
import { page as hostKeyTrust } from "./host-key-trust/page.mjs";

const pages = [terminalFlow, tmuxSessions, hostKeyTrust];
const wanted = new Set(process.argv.slice(2));

for (const page of pages) {
  if (wanted.size && !wanted.has(page.slug)) continue;
  await buildPage(page);
}
