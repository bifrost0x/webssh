// The audit lines of what a browser refused under the pages' security
// policy during a run. The backend launcher collects them from the server's
// output, the reporter fails the run when there are any: a page that trips
// its own policy would break once the policy is enforced.
const fs = require('node:fs');
const path = require('node:path');

const file = path.join('.test-run.tmp', `policy-violations-${process.env.WEBSSH_E2E_PORT || '4173'}.log`);
// Specs that test the reporting itself use this host.
const deliberate = 'e2e-deliberate.invalid';

function reset() {
    fs.rmSync(file, {force: true});
}

function collect(chunk) {
    const lines = String(chunk).split('\n').filter(line => line.includes('CSP_VIOLATION') && !line.includes(deliberate));
    if (!lines.length) return;
    fs.mkdirSync(path.dirname(file), {recursive: true});
    fs.appendFileSync(file, lines.join('\n') + '\n');
}

class PolicyViolationReporter {
    onEnd() {
        const found = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '';
        if (!found) return;
        console.error(`Pages violated their own security policy:\n${found}`);
        process.exitCode = 1;
        return {status: 'failed'};
    }
}

module.exports = PolicyViolationReporter;
module.exports.collect = collect;
module.exports.reset = reset;
module.exports.deliberate = deliberate;
