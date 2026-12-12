const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const SessionReconnectPlan = require('../../static/js/session-reconnect-plan.js');

function setup(session = {}, { started = true, usable = true, keysLoaded = true } = {}) {
    const result = { attempts: [], forms: 0, notices: [] };
    const context = { document: { body: { dataset: {} } }, window: {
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
    return result;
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

test('a running attempt is mentioned instead of ignored', () => {
    assert.deepEqual(setup({}, { started: false }).notices, ['info']);
});
