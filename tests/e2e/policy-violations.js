// The audit lines of what a browser refused under the pages' security
// policy during a run. The backend launcher collects them from the server's
// output streams, the reporter fails the run when there are any: a page that trips
// its own policy would break once the policy is enforced.
const fs = require('node:fs');
const path = require('node:path');

const file = path.join('.test-run.tmp', `policy-violations-${process.env.WEBSSH_E2E_PORT || '4173'}.log`);
// Specs that test the reporting itself use this host.
const deliberate = 'e2e-deliberate.invalid';

function reset() {
    fs.rmSync(file, {force: true});
}

// A page without a signed-in user reports too, but the server refuses it:
// that leaves no audit line, only a line of the request log.
const isViolation = line => (line.includes('CSP_VIOLATION') && !line.includes(deliberate))
    || (/ path=\S*\/api\/account\/policy-violations /.test(line) && !/ status=204 /.test(line));

// The reader of one output stream; a chunk can end in the middle of a line.
function collect() {
    let rest = '';
    return chunk => {
        const lines = (rest + chunk).split('\n');
        rest = lines.pop();
        const found = lines.filter(isViolation);
        if (!found.length) return;
        fs.mkdirSync(path.dirname(file), {recursive: true});
        fs.appendFileSync(file, found.join('\n') + '\n');
    };
}

class PolicyViolationReporter {
    onTestEnd() {
        this.ran = true;
    }

    onEnd() {
        // Listing the tests starts no backend; the file is of an earlier run.
        if (!this.ran) return;
        const found = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '';
        fs.rmSync(file, {force: true});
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
