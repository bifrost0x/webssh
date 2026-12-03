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

// The workspace page as one text: index.gohtml with its index_* partials
// written in where the page includes them.
function indexPage() {
    const definitions = new Map();
    for (const file of files('internal/httpapi/pages', '.gohtml').filter(name => /\/index_[a-z_]+\.gohtml$/.test(name))) {
        for (const [, name, body] of read(file).matchAll(/\{\{define "(index_[a-z_]+)"\}\}([\s\S]*?)\{\{end\}\}\n?$/g)) definitions.set(name, body);
    }
    const expand = text => text.replace(/\{\{template "(index_[a-z_]+)" \$\}\}/g, (call, name) => {
        if (!definitions.has(name)) throw new Error(`missing partial ${name}`);
        return expand(definitions.get(name));
    });
    return expand(read('internal/httpapi/pages/index.gohtml'));
}

function count(source, needle) {
    return source.split(needle).length - 1;
}

function files(directory, extension) {
    return fs.readdirSync(path.join(root, directory)).filter(name => name.endsWith(extension)).sort()
        .map(name => path.posix.join(directory, name));
}

module.exports = {at, between, count, files, indexPage, read, root};
