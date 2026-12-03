// Reads repository sources as text for contract tests that check page
// markup, stylesheets and scripts without running them.
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../../..');

function read(file) {
    return fs.readFileSync(path.join(root, file), 'utf8');
}

// The position of needle in source at or after from; a missing needle is an
// error, so a moved landmark fails the test instead of matching nothing.
function at(source, needle, from = 0) {
    const index = source.indexOf(needle, from);
    if (index < 0) throw new Error(`not found: ${needle}`);
    return index;
}

// The text from start up to end (exclusive), both located with at().
function between(source, start, end, {from = 0} = {}) {
    const first = at(source, start, from);
    return source.slice(first, at(source, end, first));
}

function count(source, needle) {
    return source.split(needle).length - 1;
}

function files(directory, extension) {
    return fs.readdirSync(path.join(root, directory)).filter(name => name.endsWith(extension)).sort()
        .map(name => path.posix.join(directory, name));
}

module.exports = {at, between, count, files, read, root};
