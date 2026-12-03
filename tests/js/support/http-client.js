// Loads static/js/http-client.js into a vm context the way a page loads it
// before its scripts, so window.WebSSHHttp uses the context's fetch and
// document.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../../static/js/http-client.js'), 'utf8');

function withHttpClient(context) {
    vm.runInNewContext(source, context);
    return context;
}

module.exports = {withHttpClient};
