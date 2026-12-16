// Acceptance specs that need their own backend and the test lab. Each spec file starts its own server (../acceptance/backend.js). Run
// from the repository root:
//   npx playwright test -c tests/e2e/lab/playwright.config.js
const path = require('node:path');
const {ensureOutputDir} = require('../output-dir');

// Every run gets its own output directory unless one is given
// (tests/e2e/output-dir.js).
ensureOutputDir();

module.exports = {
    testDir: __dirname,
    testMatch: '*.spec.js',
    fullyParallel: false,
    workers: 1,
    forbidOnly: true,
    retries: process.env.CI ? 1 : 0,
    timeout: 180_000,
    expect: {timeout: 10_000},
    outputDir: path.join(process.env.WEBSSH_E2E_OUTPUT_DIR, 'lab'),
    reporter: [['list']],
    use: {
        actionTimeout: 20_000,
        trace: 'retain-on-failure',
        screenshot: 'only-on-failure',
        viewport: {width: 1440, height: 900},
    },
};
