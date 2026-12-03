// Curated selections of the browser suite (tests/e2e/tiers.json). A tier
// restricts the CI runner to its spec files; without one the runner takes
// the whole suite.
const fs = require('node:fs');
const path = require('node:path');

const repoRoot = path.resolve(__dirname, '..');
const tiersFile = path.join(repoRoot, 'tests', 'e2e', 'tiers.json');

// Checks the tier definitions against the spec files on disk and returns
// them by name. Exported for tests/js.
function validateTiers(tiers, specExists) {
    const names = Object.keys(tiers).filter(key => key !== 'description');
    if (!names.length) throw new Error('tiers.json defines no tier');
    for (const name of names) {
        const entries = tiers[name];
        if (!Array.isArray(entries) || !entries.length) throw new Error(`tiers.json: ${name} lists no spec`);
        const seen = new Set();
        for (const entry of entries) {
            if (!entry || typeof entry.file !== 'string' || !entry.file.endsWith('.spec.js')) throw new Error(`tiers.json: ${name} has an entry without a spec file`);
            if (typeof entry.reason !== 'string' || !entry.reason.trim()) throw new Error(`tiers.json: ${name}: ${entry.file} needs a reason`);
            if (seen.has(entry.file)) throw new Error(`tiers.json: ${name}: ${entry.file} listed twice`);
            if (!specExists(entry.file)) throw new Error(`tiers.json: ${name}: ${entry.file} does not exist`);
            seen.add(entry.file);
        }
    }
    return Object.fromEntries(names.map(name => [name, tiers[name].map(entry => entry.file)]));
}

function loadTiers() {
    const tiers = JSON.parse(fs.readFileSync(tiersFile, 'utf8'));
    return validateTiers(tiers, file => fs.existsSync(path.join(repoRoot, 'tests', 'e2e', file)));
}

// The spec paths of a tier, relative to the repository root, as Playwright
// takes them on its command line.
function tierSpecs(name) {
    const tiers = loadTiers();
    if (!Object.hasOwn(tiers, name)) throw new Error(`Unknown E2E tier: ${name}`);
    return tiers[name].map(file => path.posix.join('tests', 'e2e', file));
}

module.exports = {loadTiers, tierSpecs, validateTiers};
