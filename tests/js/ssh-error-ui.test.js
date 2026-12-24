const assert = require('node:assert/strict');
const test = require('node:test');

const { describeSSHError } = require('../../static/js/ssh-error-ui.js');


test('host-key changes get a fail-closed explanation and same-origin trust action', () => {
    const values = {
        'sshErrors.hostKeyChanged': 'Der Server zeigt einen anderen SSH-Host-Schlüssel. WebSSH hat die Verbindung blockiert.',
        'sshErrors.reviewTrust': 'SSH-Host-Vertrauen prüfen',
    };
    const result = describeSSHError(
        { code: 'host_key_changed', error: 'SSH host key changed' },
        key => values[key] || key,
        '/webssh',
    );

    assert.deepEqual(result, {
        message: values['sshErrors.hostKeyChanged'],
        type: 'error',
        multiline: true,
        duration: 30000,
        action: {
            label: values['sshErrors.reviewTrust'],
            url: '/webssh/security#ssh-host-trust',
        },
    });
});


test('generic SSH errors retain their safe server message without an action', () => {
    const result = describeSSHError(
        { error: 'Authentication failed - invalid credentials' },
        () => null,
        '',
    );

    assert.deepEqual(result, {
        message: 'SSH error: Authentication failed - invalid credentials',
        type: 'error',
        duration: undefined,
    });
});


test('a refused tailnet route explains that Tailscale SSH is required', () => {
    const values = {
        'sshErrors.tailscaleRouteRestricted': 'Dieser Host wird über das Tailnet erreicht.',
    };
    const result = describeSSHError(
        { code: 'tailscale_route_restricted', error: 'This target is on the tailnet and requires Tailscale SSH' },
        key => values[key] || key,
        '',
    );

    assert.deepEqual(result, {
        message: values['sshErrors.tailscaleRouteRestricted'],
        type: 'error',
        duration: 12000,
    });
    assert.match(
        describeSSHError({ code: 'tailscale_route_restricted' }, () => null, '').message,
        /Tailscale SSH/,
    );
});

test('a refused tailnet route names the admin setting and links to it for administrators', () => {
    const values = {
        'sshErrors.tailscaleRouteRestrictedAdmin': 'Einstellung „Normales SSH zu Tailnet-Knoten sperren“ ausschalten.',
        'sshErrors.openTailnetSetting': 'Einstellung öffnen',
    };
    const result = describeSSHError(
        { code: 'tailscale_route_restricted' },
        key => values[key] || key,
        '/webssh',
        { isAdmin: true },
    );

    assert.deepEqual(result, {
        message: values['sshErrors.tailscaleRouteRestrictedAdmin'],
        type: 'error',
        duration: 12000,
        action: { label: 'Einstellung öffnen', url: '/webssh/settings#ssh-rules' },
    });
    const fallback = describeSSHError({ code: 'tailscale_route_restricted' }, () => null, '', { isAdmin: true });
    assert.match(fallback.message, /Block ordinary SSH to tailnet nodes/);
    assert.equal(fallback.action.url, '/settings#ssh-rules');
    const user = describeSSHError({ code: 'tailscale_route_restricted' }, () => null, '', { isAdmin: false });
    assert.match(user.message, /ask your administrator/);
    assert.equal(user.action, undefined);
});

test('the administrator hint comes from the page and defaults to a regular user', () => {
    const previous = globalThis.document;
    try {
        globalThis.document = { querySelector: () => ({ content: 'true' }) };
        assert.ok(describeSSHError({ code: 'tailscale_route_restricted' }, () => null, '').action);
        globalThis.document = { querySelector: () => null };
        assert.equal(describeSSHError({ code: 'tailscale_route_restricted' }, () => null, '').action, undefined);
    } finally {
        if (previous === undefined) { delete globalThis.document; } else { globalThis.document = previous; }
    }
});

test('no common SSH algorithm points to the legacy algorithm option', () => {
    const english = describeSSHError({ code: 'no_common_algorithm', error: 'No common SSH algorithm.' }, key => key);
    assert.match(english.message, /no SSH algorithm in common/);
    assert.match(english.message, /"Allow legacy SSH algorithms"/);
    assert.equal(english.type, 'error');
    assert.equal(english.action, undefined);

    const german = describeSSHError(
        { code: 'no_common_algorithm', error: 'No common SSH algorithm.' },
        key => ({ 'sshErrors.noCommonAlgorithm': 'Kein gemeinsames Verfahren.' }[key] || key),
    );
    assert.equal(german.message, 'Kein gemeinsames Verfahren.');
});


test('a jump host that refuses forwarding is named with the next step', () => {
    const values = {
        'sshErrors.jumpForwardingRefusedNamed': 'Jump-Host {name} leitet nicht weiter.',
        'sshErrors.jumpForwardingRefused': 'Der Jump-Host leitet nicht weiter.',
    };
    const named = describeSSHError({ code: 'jump_forwarding_refused', error: 'x' }, key => values[key] || key, '',
        { jumpHostName: '<bastion>' });
    assert.deepEqual(named, { message: 'Jump-Host <bastion> leitet nicht weiter.', type: 'error', duration: 12000 });
    const unnamed = describeSSHError({ code: 'jump_forwarding_refused', error: 'x' }, () => null, '');
    assert.match(unnamed.message, /^The jump host does not forward connections to this host\. Allow TCP forwarding/);
});

test('a host key that was not confirmed says how to continue', () => {
    const result = describeSSHError({ code: 'host_key_not_accepted', error: 'The host key was not accepted.' }, () => null, '');
    assert.match(result.message, /Connect again and compare the fingerprint/);
    assert.equal(result.type, 'error');
});

test('a full session limit names the limit and the next step', () => {
    const data = { code: 'busy', error: 'Maximum number of sessions reached.' };
    const own = describeSSHError({ ...data, details: { quota_scope: 'per_user', quota_limit: 5 } }, () => null, '');
    assert.match(own.message, /your limit of SSH sessions \(5\)\. Close a session/);
    const server = describeSSHError({ ...data, details: { quota_scope: 'global', quota_limit: 10 } }, () => null, '');
    assert.match(server.message, /^The server has reached its limit/);
    assert.match(describeSSHError(data, () => null, '').message, /Maximum number of sessions reached\./);
});

test('a full limit of file connections speaks of file tabs, not of SSH sessions', () => {
    const describe = scope => describeSSHError({ code: 'busy', error: 'Maximum number of quick connections reached',
        details: { quota_kind: 'quick_connection', quota_scope: scope, quota_limit: 10 } }, () => null, '').message;
    assert.match(describe('per_user'), /open file connections \(10\)\. Close a file tab/);
    assert.match(describe('global'), /^The server has reached its limit of open file connections/);
});


test('a changed host key names the key the server presented', () => {
    const fingerprint = 'SHA256:' + 'A'.repeat(42) + 'k';
    const base = 'The server presented a different SSH host key. WebSSH blocked the connection. Verify the change before removing the stored trust entry.';
    const describe = details => describeSSHError({ code: 'host_key_changed', error: 'SSH host key changed', details }, () => null, '');

    assert.equal(describe({ hop: 'target', key_type: 'ssh-ed25519', fingerprint }).message,
        `${base}\nKey presented by the server: ssh-ed25519 ${fingerprint}`);
    assert.equal(describe({ hop: 'jump_host', key_type: 'ecdsa-sha2-nistp256', fingerprint }).message,
        `${base}\nKey presented by the jump host: ecdsa-sha2-nistp256 ${fingerprint}`);
    // Pages and servers without the details keep the message of today.
    assert.equal(describe(undefined).message, base);
    for (const details of [
        { key_type: 'ssh-ed25519' },
        { key_type: 'ssh-ed25519', fingerprint: 'MD5:aa:bb' },
        { key_type: '<img src=x>', fingerprint },
        { key_type: 'ssh-ed25519', fingerprint: `${fingerprint} <b>` },
    ]) {
        assert.equal(describe(details).message, base);
    }

    const values = { 'sshErrors.hostKeyChangedPresented': 'Vom Server präsentierter Schlüssel: {keyType} {fingerprint}' };
    const translatedResult = describeSSHError(
        { code: 'host_key_changed', details: { key_type: 'rsa-sha2-512', fingerprint } },
        key => values[key] || key,
        '',
    );
    assert.match(translatedResult.message, new RegExp(`Vom Server präsentierter Schlüssel: rsa-sha2-512 ${fingerprint.replace('+', '\\+')}$`));
});

test('a host without the required post-quantum key exchange is explained with its version', () => {
    const target = describeSSHError({ code: 'post_quantum_unavailable', error: 'x',
        details: { hop: 'target', server_version: 'OpenSSH_9.6p1' } }, () => null, '');
    assert.equal(target.type, 'error');
    assert.match(target.message, /^The host does not support the post-quantum key exchange mlkem768x25519-sha256/);
    assert.match(target.message, /The server reports OpenSSH_9\.6p1\./);
    assert.match(target.message, /For OpenSSH servers it needs 9\.9 or later with mlkem768x25519-sha256 allowed in KexAlgorithms\./);
    assert.match(target.message, /sntrup761x25519-sha512@openssh\.com/);

    const jump = describeSSHError({ code: 'post_quantum_unavailable', details: { hop: 'jump_host' } }, () => null, '');
    assert.match(jump.message, /^The jump host does not support/);
    assert.doesNotMatch(jump.message, /server reports/);

    // A version that is not shaped like one is left out.
    const odd = describeSSHError({ code: 'post_quantum_unavailable',
        details: { hop: 'target', server_version: '<img src=x>' } }, () => null, '');
    assert.doesNotMatch(odd.message, /img|server reports/);

    const german = describeSSHError({ code: 'post_quantum_unavailable', details: { server_version: 'OpenSSH_9.2p1' } },
        key => ({
            'sshErrors.postQuantumUnavailable': 'Kein PQ.',
            'sshErrors.postQuantumServerVersion': 'Version {version}.',
            'sshErrors.postQuantumHint': 'Hinweis.',
        }[key] || key));
    assert.equal(german.message, 'Kein PQ. Version OpenSSH_9.2p1. Hinweis.');
});

test('a changed host key lists the saved keys next to the presented one', () => {
    const presented = 'SHA256:' + 'A'.repeat(42) + 'k';
    const saved = 'SHA256:' + 'B'.repeat(42) + 'Q';
    const base = 'The server presented a different SSH host key. WebSSH blocked the connection. Verify the change before removing the stored trust entry.';
    const result = describeSSHError({
        code: 'host_key_changed',
        details: {
            hop: 'target', key_type: 'ssh-ed25519', fingerprint: presented,
            pinned: [
                { key_type: 'ssh-ed25519', fingerprint: saved, scope: 'user' },
                { key_type: '<script>', fingerprint: saved },
                'junk',
            ],
        },
    }, () => null, '/w');
    assert.equal(result.message,
        `${base}\nKey presented by the server: ssh-ed25519 ${presented}\nSaved key: ssh-ed25519 ${saved}`);
    assert.equal(result.action.url, '/w/security#ssh-host-trust');
    const notAList = describeSSHError({ code: 'host_key_changed', details: { pinned: 'x' } }, () => null, '');
    assert.equal(notAList.message, base);
});

test('a revoked host key is explained with the presented key and the trust action', () => {
    const presented = 'SHA256:' + 'C'.repeat(42) + 'g';
    const result = describeSSHError({
        code: 'host_key_revoked', error: 'The host key is revoked.',
        details: { hop: 'jump_host', key_type: 'ssh-ed25519', fingerprint: presented },
    }, () => null, '');
    assert.equal(result.message,
        `The server presented a host key that is revoked for this host. WebSSH blocked the connection.\nKey presented by the jump host: ssh-ed25519 ${presented}`);
    assert.equal(result.type, 'error');
    assert.equal(result.action.url, '/security#ssh-host-trust');
});

test('a refused shared host says what its owner has to do', () => {
    const data = {code: 'conflict', reason: 'host_share_changed', error: 'The owner changed this host.'};
    assert.deepEqual(describeSSHError(data, key => (key === 'serverText.host_share_changed' ? 'Neu teilen lassen.' : key)),
        {message: 'Neu teilen lassen.', type: 'error', duration: 12000});
    assert.equal(describeSSHError(data, key => key).message, data.error);
});
