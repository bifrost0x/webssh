const test = require('node:test');
const assert = require('node:assert/strict');
const {reconnectPlan, reconnectPayload} = require('../../static/js/session-reconnect-plan.js');

const saved = records => ({loaded: true, getById: id => records[id] || null});
const state = (overrides = {}) => ({
    keys: [{id: 'usable', usable: true}, {id: 'unusable', usable: false}],
    keysLoaded: true,
    jumpHosts: saved({'jump-key': {id: 'jump-key', auth_type: 'key'}, 'jump-password': {id: 'jump-password', auth_type: 'password'}}),
    socksProxies: saved({'socks-open': {id: 'socks-open', auth_type: 'none'}, 'socks-password': {id: 'socks-password', auth_type: 'password'}}),
    ...overrides,
});
const base = {host: 'host.example', port: 22, username: 'ops', connected: true};

test('reconnect plan: each kind of authentication', () => {
    const cases = [
        ['password', {authType: 'password'}, {}, 'form', 'password'],
        ['password assigned to the host', {authType: 'password'}, {savedPassword: () => true}, 'direct', 'password'],
        ['password not assigned', {authType: 'password'}, {savedPassword: () => false}, 'form', 'password'],
        ['key usable', {authType: 'key', keyId: 'usable'}, {}, 'direct', 'key'],
        ['key without authType', {keyId: 'usable'}, {}, 'direct', 'key'],
        ['key unusable', {authType: 'key', keyId: 'unusable'}, {}, 'form', 'key-unusable'],
        ['key missing', {authType: 'key', keyId: 'deleted'}, {}, 'form', 'key-missing'],
        ['key auth without a key', {authType: 'key'}, {}, 'form', 'password'],
        ['key list not loaded', {authType: 'key', keyId: 'usable'}, {keysLoaded: false}, 'form', 'keys-not-loaded'],
        ['tailscale', {authType: 'tailscale'}, {keysLoaded: false, keys: []}, 'direct', 'tailscale'],
    ];
    for (const [name, session, overrides, mode, reason] of cases) {
        const plan = reconnectPlan({...base, ...session}, state(overrides));
        assert.deepEqual([plan.mode, plan.reason], [mode, reason], name);
    }
});

test('reconnect plan: each route with key and with password authentication', () => {
    const notLoaded = {jumpHosts: {loaded: false, getById: () => ({auth_type: 'key'})},
        socksProxies: {loaded: false, getById: () => ({auth_type: 'none'})}};
    const cases = [
        ['none', {}, {}, null, null],
        ['saved jump, key auth', {jumpHostId: 'jump-key', viaJump: 'bastion'}, {}, null, {proxy_jump: {jump_host_id: 'jump-key'}}],
        ['saved jump, password auth', {jumpHostId: 'jump-password', viaJump: 'bastion'}, {}, 'route-password'],
        ['jump not loaded', {jumpHostId: 'jump-key'}, notLoaded, 'route-unresolved'],
        ['deleted jump', {jumpHostId: 'gone'}, {}, 'route-unresolved'],
        ['legacy jump without id', {viaJump: 'bastion.example'}, {}, 'route-unresolved'],
        ['route not known', {reconnectRouteKnown: false}, {}, 'route-unresolved'],
        ['saved SOCKS, no auth', {socksProxyId: 'socks-open', viaSocks: true}, {}, null, {socks_proxy: {socks_proxy_id: 'socks-open'}}],
        ['saved SOCKS, password auth', {socksProxyId: 'socks-password', viaSocks: true}, {}, 'route-password'],
        ['SOCKS not loaded', {socksProxyId: 'socks-open', viaSocks: true}, notLoaded, 'route-unresolved'],
        ['deleted SOCKS', {socksProxyId: 'gone', viaSocks: true}, {}, 'route-unresolved'],
        ['legacy SOCKS without id', {viaSocks: true}, {}, 'route-unresolved'],
        ['SOCKS route not known', {socksProxyId: 'socks-open', viaSocks: true, reconnectRouteKnown: false}, {}, 'route-unresolved'],
        ['jump and SOCKS together', {socksProxyId: 'socks-open', viaSocks: true, jumpHostId: 'jump-key'}, {}, 'route-unresolved'],
    ];
    for (const [name, route, overrides, routeReason, sent] of cases) {
        for (const auth of [{authType: 'key', keyId: 'usable'}, {authType: 'password'}]) {
            const session = {...base, ...auth, ...route};
            const plan = reconnectPlan(session, state(overrides));
            const reason = routeReason || (auth.authType === 'password' ? 'password' : null);
            assert.deepEqual([plan.mode, plan.reason], reason ? ['form', reason] : ['direct', 'key'], `${name}, ${auth.authType}`);
            if (plan.mode !== 'direct') continue;
            const payload = reconnectPayload(session, plan);
            assert.deepEqual({proxy_jump: payload.proxy_jump, socks_proxy: payload.socks_proxy},
                {proxy_jump: sent?.proxy_jump, socks_proxy: sent?.socks_proxy}, name);
        }
    }
});

test('reconnect plan: persistent candidate, live and ended sessions', () => {
    const key = {authType: 'key', keyId: 'usable'};
    const cases = [
        ['live', {...key, connected: true}, 'direct', 'key'],
        ['ended', {...key, connected: false}, 'direct', 'key'],
        ['persistent tmux candidate', {...key, connected: false, isPersistentCandidate: true, useTmux: true, tmuxSessionName: 't'}, 'direct', 'key'],
        ['persistent candidate without tmux', {...key, connected: false, isPersistentCandidate: true}, 'form', 'not-tmux'],
        ['persistent candidate with a password', {authType: 'password', isPersistentCandidate: true, useTmux: true}, 'form', 'password'],
        ['persistent candidate with a deleted key', {authType: 'key', keyId: 'deleted', isPersistentCandidate: true, useTmux: true}, 'form', 'key-missing'],
    ];
    for (const [name, session, mode, reason] of cases) {
        const plan = reconnectPlan({...base, ...session}, state());
        assert.deepEqual([plan.mode, plan.reason], [mode, reason], name);
    }
});

test('reconnect plan: a refused sign-in is not repeated, a shared host leaves it to the server', () => {
    const refused = state({refused: () => true, savedPassword: () => true});
    for (const session of [{authType: 'key', keyId: 'usable'}, {authType: 'password'}, {authType: 'tailscale'}]) {
        const plan = reconnectPlan({...base, ...session}, refused);
        assert.deepEqual([plan.mode, plan.reason], ['form', 'refused']);
    }
    assert.equal(reconnectPlan({...base, authType: 'key', keyId: 'deleted'}, refused).reason, 'key-missing');
    assert.equal(reconnectPlan({...base, profileId: 'share:1'}, refused).mode, 'direct');
});

test('reconnect payload: field for field for every direct reconnect', () => {
    const common = {host: 'host.example', port: 2222, username: 'ops', profile_id: 'saved',
        profile_context_optional: true, display_name: 'Shelf'};
    const session = {...base, port: '2222', profileId: 'saved', displayName: 'Shelf'};
    const cases = [
        ['key', {authType: 'key', keyId: 'usable'}, {auth_type: 'key', key_id: 'usable'}],
        ['tailscale', {authType: 'tailscale', keyId: 'usable'}, {auth_type: 'tailscale'}],
        ['tmux', {keyId: 'usable', useTmux: true, tmuxSessionName: 'work', useHerdr: true},
            {auth_type: 'key', key_id: 'usable', use_tmux: true, reconnect_tmux_name: 'work'}],
        ['herdr', {keyId: 'usable', useHerdr: true, herdr: true}, {auth_type: 'key', key_id: 'usable', use_herdr: true}],
        ['persistent candidate', {keyId: 'usable', isPersistentCandidate: true, connected: false, useTmux: true, tmuxSessionName: 'work'},
            {auth_type: 'key', key_id: 'usable', use_tmux: true, reconnect_tmux_name: 'work'}],
        ['saved jump', {keyId: 'usable', jumpHostId: 'jump-key', viaJump: 'bastion'},
            {auth_type: 'key', key_id: 'usable', proxy_jump: {jump_host_id: 'jump-key'}}],
        ['saved SOCKS', {authType: 'tailscale', socksProxyId: 'socks-open', viaSocks: true},
            {auth_type: 'tailscale', socks_proxy: {socks_proxy_id: 'socks-open'}}],
    ];
    for (const [name, fields, expected] of cases) {
        const target = {...session, ...fields};
        const plan = reconnectPlan(target, state());
        assert.equal(plan.mode, 'direct', name);
        assert.deepEqual(reconnectPayload(target, plan), {...common, ...expected}, name);
    }
    const assigned = {...session, authType: 'password'};
    assert.deepEqual(reconnectPayload(assigned, reconnectPlan(assigned, state({savedPassword: () => true}))),
        {...common, auth_type: 'password', credential_id: 'saved'});
    const quick = {...base, keyId: 'usable'};
    assert.deepEqual(reconnectPayload(quick, reconnectPlan(quick, state())), {host: 'host.example', port: 22, username: 'ops',
        profile_id: null, profile_context_optional: true, auth_type: 'key', display_name: undefined, key_id: 'usable'});
});

test('reconnect payload: only a direct plan has one', () => {
    const session = {...base, authType: 'password'};
    assert.throws(() => reconnectPayload(session, reconnectPlan(session, state())), /direct plan/);
    assert.throws(() => reconnectPayload(session, null), /direct plan/);
});

test('a host of another account reconnects by its share, without a form or a credential of this account', () => {
    for (const fields of [{authType: 'key'}, {authType: 'password'}, {authType: 'key', viaJump: 'x', reconnectRouteKnown: false}]) {
        const session = {...base, ...fields, profileId: 'share:abc', displayName: 'Shelf'};
        const plan = reconnectPlan(session, state());
        assert.deepEqual([plan.mode, plan.reason], ['direct', 'shared']);
        assert.deepEqual(reconnectPayload(session, plan), {host: 'host.example', port: 22, username: 'ops', profile_id: 'share:abc',
            profile_context_optional: true, auth_type: 'password', display_name: 'Shelf'});
    }
});
