// Source contracts that keep command-set state from leaking between targets.
const assert = require('node:assert/strict');
const test = require('node:test');
const {at, between, read} = require('./support/source-text');

test('app exposes a complete connection profile reset helper', () => {
    const helper = read('static/js/app.js').match(/window\.clearConnectionProfileState\s*=\s*\(\)\s*=>\s*\{(.*?)\n\s*\};/s);
    assert.ok(helper);
    for (const fragment of [
        'ConnectionCommandManager?.clear()',
        'ProfileManager.clearLegacyCommands()',
        "document.getElementById('connectionProfileContext')",
        "profileContext?.classList.add('hidden')",
        "document.getElementById('connectionProfileContextName')",
        "profileContextName.textContent = ''",
    ]) assert.ok(helper[1].includes(fragment), fragment);
});

test('new connections and history targets clear command-set state', () => {
    const source = read('static/js/app.js');
    const modal = between(source, 'function openConnectionModalForPane', 'function getDefaultPaneIndex');
    const historyClick = between(source, "option.addEventListener('click'", 'container.appendChild(option)');
    assert.ok(modal.includes('window.clearConnectionProfileState();'));
    assert.ok(at(historyClick, 'window.clearConnectionProfileState();') < at(historyClick, "document.getElementById('hostInput').value = conn.host"));
});

// R2: a reconnect that needs the form goes through prefillConnectionForm only.
test('every session manager form prefill clears command-set state first (R2)', () => {
    const source = read('static/js/session-manager.js');
    const prefill = between(source, '    prefillConnectionForm(sessionId,', '    directReconnect(sessionId)');
    assert.ok(at(prefill, 'window.clearConnectionProfileState();') < at(prefill, "document.getElementById('hostInput')"));
    assert.equal(source.split('window.clearConnectionProfileState();').length - 1, 1);
});

test('submit does not clear commands before validation can finish', () => {
    const source = read('static/js/app.js');
    const submit = source.slice(at(source, "getElementById('connectionForm').addEventListener('submit'"));
    assert.equal(submit.slice(0, at(submit, 'const started = startConnection')).includes('clearConnectionProfileState'), false);
});
