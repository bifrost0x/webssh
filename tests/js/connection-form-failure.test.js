const test = require('node:test');
const assert = require('node:assert/strict');
const { createFormFailure, describeSSHError } = require('../../static/js/ssh-error-ui.js');

function element() {
    const classes = new Set();
    const attributes = new Map();
    const listeners = {};
    return {
        value: '', hidden: true, dataset: {}, children: [], textContent: '', attributes,
        classList: { add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c) },
        setAttribute: (name, value) => attributes.set(name, value),
        removeAttribute: name => attributes.delete(name),
        addEventListener: (type, listener) => { listeners[type] = listener; },
        fire: type => listeners[type]?.(),
        append(...nodes) { this.children.push(...nodes); },
        replaceChildren() { this.children = []; },
    };
}

function form() {
    const nodes = {};
    for (const id of ['connectionForm', 'connectionError', 'passwordInput', 'jumpHostPasswordInput', 'socksProxyPasswordInput']) {
        nodes[id] = element();
    }
    const failure = createFormFailure({ getElementById: id => nodes[id], createElement: element });
    const focused = [];
    const show = (id, data) => failure.show(id, data, { message: 'Refused.' }, field => focused.push(field));
    return { nodes, failure, focused, show };
}

const typed = { target: 'target-pw', jump_host: 'jump-pw' };

test('only the refused password is asked again', () => {
    for (const [hop, refused, kept, value] of [
        ['jump_host', 'jumpHostPasswordInput', 'passwordInput', 'target-pw'],
        ['target', 'passwordInput', 'jumpHostPasswordInput', 'jump-pw'],
    ]) {
        const { nodes, failure, focused, show } = form();
        failure.started('r1', typed);
        assert.equal(show('r1', { code: 'auth_failed', details: { hop } }), true);
        assert.equal(nodes.connectionError.hidden, false);
        assert.equal(nodes.connectionError.children[0].textContent, 'Refused.');
        assert.deepEqual(focused, [nodes[refused]]);
        assert.equal(nodes[refused].attributes.get('aria-invalid'), 'true');
        assert.equal(nodes[refused].value, '');
        assert.equal(nodes[kept].value, value);

        nodes.connectionForm.fire('input');
        assert.equal(nodes.connectionError.hidden, true);
        assert.equal(nodes[refused].attributes.has('aria-invalid'), false);
        assert.equal(nodes[kept].value, value, 'typing keeps the accepted password');

        failure.reset();
        assert.equal(nodes[kept].value, '', 'closing the dialog or choosing another host drops it');
    }
});

test('typed passwords are dropped with the attempt they belong to', () => {
    for (const end of [
        ({ nodes }) => nodes.connectionForm.fire('input'),
        ({ failure }) => failure.forget(),
        ({ failure }) => failure.reset(),
        ({ failure }) => failure.started('r2', {}),
    ]) {
        const page = form();
        page.failure.started('r1', typed);
        end(page);
        page.show('r1', { code: 'auth_failed', details: { hop: 'jump_host' } });
        assert.equal(page.nodes.passwordInput.value, '');
    }
});

test('other failures give the reason without touching a password', () => {
    const { nodes, failure, focused, show } = form();
    failure.started('r1', typed);
    show('r1', { code: 'unreachable' });
    assert.equal(nodes.connectionError.hidden, false);
    assert.equal(nodes.passwordInput.value, '');
    assert.deepEqual(focused, []);
});

test('a refused sign-in names the host that refused it', () => {
    const data = { code: 'auth_failed', error: 'Authentication failed.', route: { host: 'inner.lan', jump_host_id: 'j' } };
    const text = (hop, options, route = data.route) => describeSSHError({ ...data, route, details: { hop } }, () => null, '', options).message;
    assert.match(text('jump_host', { jumpHostName: 'bastion' }), /^Jump host bastion refused the sign-in\./);
    assert.match(text('jump_host', {}), /^The jump host refused the sign-in\./);
    assert.match(text('target', {}), /accepted the sign-in, but the target host inner\.lan refused it\./);
    assert.match(text('target', {}, { host: 'inner.lan', jump_host_id: '' }), /^inner\.lan refused the sign-in\. .*expired/);
    assert.equal(text('target', {}, null), 'SSH error: Authentication failed.', 'no name, no claim');
});

test('the presented host key is shown as text in the dialog', () => {
    const { nodes, failure } = form();
    const fingerprint = 'SHA256:' + 'b'.repeat(43);
    const data = { code: 'host_key_changed', details: { hop: 'target', key_type: 'ssh-ed25519', fingerprint } };
    failure.show('r1', data, describeSSHError(data, () => null, ''), () => {});
    const [text, action] = nodes.connectionError.children;
    assert.match(text.textContent, new RegExp(`Key presented by the server: ssh-ed25519 ${fingerprint}$`));
    assert.equal(text.children.length, 0);
    assert.equal(action.textContent, 'Review SSH host trust');
});
