const test = require('node:test');
const assert = require('node:assert/strict');

const {
    buildSessionContext
} = require('../../static/js/webssh2-shell.js');

test('session context is explicit and never invents connection data', () => {
    assert.deepEqual(buildSessionContext(null), {
        connected: false,
        title: 'No active session',
        host: '—',
        user: '—',
        persistence: 'Not active',
        transport: ''
    });
    assert.deepEqual(buildSessionContext({
        displayName: 'Production Edge',
        host: 'edge.example',
        port: 2222,
        username: 'ops',
        connected: true,
        hostKeyVerified: true,
        useTmux: true,
        tmuxSessionName: 'ops-main',
        viaJump: 'bastion.example'
    }), {
        connected: true,
        title: 'Production Edge',
        host: 'edge.example:2222',
        user: 'ops',
        persistence: 'tmux · ops-main',
        transport: 'SSH via bastion.example'
    });
});

test('session context accepts localized product copy', () => {
    const translations = {
        'workspace.noActiveSession': 'Keine aktive Sitzung',
        'workspace.noConnectedHost': 'Kein verbundener Host',
        'workspace.notActive': 'Nicht aktiv',
        'workspace.connected': 'Verbunden',
        'workspace.hostKeyVerified': 'Host-Schlüssel überprüft',
        'workspace.standardSession': 'Standardsitzung',
    };
    const translate = key => translations[key] || key;

    assert.equal(buildSessionContext(null, translate).title, 'Keine aktive Sitzung');
    assert.deepEqual(
        buildSessionContext({
            host: 'edge.example',
            username: 'ops',
            connected: true,
            hostKeyVerified: true,
        }, translate),
        {
            connected: true,
            title: 'ops@edge.example',
            host: 'edge.example:22',
            user: 'ops',
            persistence: 'Standardsitzung',
            transport: 'SSH',
        },
    );
});

test('the status bar names the key exchange of the active session and hides it when unknown', () => {
    const fields = new Map();
    const field = id => {
        if (!fields.has(id)) {
            const classes = new Set();
            fields.set(id, {hidden: true, textContent: '', title: '', parentElement: null,
                classList: {toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)), contains: name => classes.has(name)},
                addEventListener() {}});
        }
        return fields.get(id);
    };
    let active = null;
    const sessionManager = {
        getActiveSession: () => active?.id,
        getSession: () => active,
        keyExchangeStatus: session => (session.keyExchange
            ? {postQuantum: session.postQuantum, text: session.postQuantum ? 'Post-quantum' : 'Classical key exchange', label: `label ${session.keyExchange}`}
            : null),
    };
    const shell = require('../../static/js/webssh2-shell.js').init({document: {getElementById: field}, sessionManager, translate: () => null});
    const status = field('workspaceStatusKeyExchange');

    active = {id: 'pq', host: 'srv', username: 'dev', connected: true, postQuantum: true, keyExchange: 'mlkem768x25519-sha256'};
    shell.render();
    assert.deepEqual([status.hidden, status.textContent, status.title, status.classList.contains('is-post-quantum')],
        [false, 'Post-quantum', 'label mlkem768x25519-sha256', true]);

    active = {id: 'classic', host: 'srv', username: 'dev', connected: true, postQuantum: false, keyExchange: 'curve25519-sha256'};
    shell.render();
    assert.deepEqual([status.hidden, status.textContent, status.classList.contains('is-post-quantum')], [false, 'Classical key exchange', false]);

    active = {id: 'gateway', host: 'srv', username: 'dev', connected: true, postQuantum: false, keyExchange: null};
    shell.render();
    assert.deepEqual([status.hidden, status.textContent, status.title], [true, '', '']);

    active = null;
    shell.render();
    assert.equal(status.hidden, true);
});
