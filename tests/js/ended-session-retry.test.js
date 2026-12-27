const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const SessionReconnectPlan = require('../../static/js/session-reconnect-plan.js');

function setup(session = {}, { started = true, usable = true, keysLoaded = true } = {}) {
    const result = { attempts: [], forms: 0, notices: [] };
    const context = { document: { body: { dataset: {} }, getElementById: () => null }, window: {
        ProfileManager: { keys: keysLoaded ? [{ id: 'key', usable }] : [], keysLoaded },
        JumpHostManager: { loaded: true, getById: id => (id === 'j' ? { id, auth_type: 'key' } : null) },
        SessionReconnectPlan,
        startConnection: (data, pane) => { result.attempts.push({ data, pane }); return started; },
        showNotification: (message, type) => result.notices.push(type),
    } };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/session-manager.js'), 'utf8')
        + '\n globalThis.manager = SessionManager;', context);
    const { manager } = context;
    manager.prefillConnectionForm = () => { result.forms += 1; };
    manager.paneAssignments = [null, 'ended'];
    manager.sessions.ended = { host: 'h', port: '22', username: 'u', keyId: 'key', authType: 'key', connected: false, ...session };
    manager.retryEndedSession('ended');
    return Object.assign(result, { manager, window: context.window });
}

test('an ended key session connects again in its pane without the form', () => {
    const { attempts, forms } = setup({ useTmux: true, tmuxSessionName: 'work', jumpHostId: 'j', viaJump: 'bastion' });
    assert.equal(forms, 0);
    assert.equal(attempts.length, 1);
    assert.equal(attempts[0].pane, 1);
    const { data } = attempts[0];
    assert.deepEqual([data.host, data.port, data.key_id, data.reconnect_tmux_name, data.proxy_jump.jump_host_id],
        ['h', 22, 'key', 'work', 'j']);
});

test('an ended Tailscale session needs no key', () => {
    const { attempts } = setup({ authType: 'tailscale', keyId: null });
    assert.equal(attempts[0].data.auth_type, 'tailscale');
    assert.equal('key_id' in attempts[0].data, false);
});

test('the form opens when something has to be entered or decided', () => {
    for (const [session, options] of [
        [{ authType: 'password', keyId: null }],
        [{}, { usable: false }],
        [{}, { keysLoaded: false }],
        [{ jumpHostId: 'gone', viaJump: 'bastion' }],
        [{ closeReason: 'This host is on the tailnet and requires Tailscale SSH' }],
        [{ isPersistentCandidate: true }],
    ]) {
        const { attempts, forms } = setup(session, options);
        assert.deepEqual([attempts.length, forms], [0, 1]);
    }
});

test('a refused key opens the form with the reason until it is accepted again', () => {
    const { manager, window } = setup();
    const again = () => manager.reconnectPlan(manager.sessions.ended).reason;
    const attempt = { client_request_id: 'r1', host: 'h', port: 22, username: 'u', auth_type: 'key', key_id: 'key' };
    manager.takeOffer(attempt);
    manager.returnOffer('r1');
    assert.equal(again(), 'key', 'a timeout says nothing about the key');
    manager.takeOffer(attempt);
    manager.returnOffer('r1', { refused: true });
    assert.equal(again(), 'refused');
    manager.sessions.ended.keyId = 'other';
    window.ProfileManager.keys.push({ id: 'other', usable: true });
    assert.equal(again(), 'key', 'another key was not refused');
    manager.sessions.ended.keyId = 'key';
    manager.takeOffer({ ...attempt, client_request_id: 'r2' });
    manager.signInAccepted('r2');
    assert.equal(again(), 'key');
});

test('a refusal belongs to the route, and a saved password counts under either id', () => {
    const { manager } = setup();
    const refuse = attempt => { manager.takeOffer({ client_request_id: 'r', host: 'h', port: 22, username: 'u', ...attempt }); manager.returnOffer('r', { refused: true }); };
    const session = { host: 'h', port: '22', username: 'u', authType: 'key', keyId: 'key' };
    refuse({ auth_type: 'key', key_id: 'key', proxy_jump: { jump_host_id: 'a' } });
    assert.equal(manager.signInRefused({ ...session, jumpHostId: 'a' }), true);
    assert.equal(manager.signInRefused({ ...session, jumpHostId: 'b' }), false);
    assert.equal(manager.signInRefused(session), false);
    const saved = { host: 'h', port: 22, username: 'u', authType: 'password', profileId: 'profile' };
    refuse({ auth_type: 'password' });
    assert.equal(manager.signInRefused(saved), false, 'a mistyped password is not the saved one');
    refuse({ auth_type: 'password', credential_id: 'profile' });
    assert.equal(manager.signInRefused(saved), true);
    manager.takeOffer({ client_request_id: 'form', host: 'h', port: 22, username: 'u', auth_type: 'password', credential_id: 'vault-1' });
    manager.signInAccepted('form');
    assert.equal(manager.signInRefused(saved), false);
});

test('a running attempt is mentioned instead of ignored', () => {
    assert.deepEqual(setup({}, { started: false }).notices, ['info']);
});
