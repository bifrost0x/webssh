const test = require('node:test');
const assert = require('node:assert/strict');
const SavedHostRoute = require('../../static/js/saved-host-route.js');

const saved = {id: 'p', host: 'example.com', port: 22, username: 'u'};

test('saved host route: the host compares as the server canonicalizes it', () => {
    const cases = [
        ['Example.COM', 'example.com', true],
        ['example.com.', 'example.com', true],
        ['  example.com  ', 'example.com', true],
        ['[::1]', '::1', true],
        ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1', true],
        ['Bücher.example', 'Bücher.example', true],
        ['example.org', 'example.com', false],
        ['::2', '::1', false],
        // Never equal unless the server agrees: its IDNA 2003 rules and its
        // reading of IPv4 shorthand differ from the browser's URL parser.
        ['straße.de', 'xn--strae-oqa.de', false],
        ['straße.de', 'strasse.de', false],
        ['Bücher.example', 'xn--bcher-kva.example', false],
        ['010.0.0.1', '8.0.0.1', false],
        ['10.1', '10.0.0.1', false],
        ['0x7f.0.0.1', '127.0.0.1', false],
        ['10.0.0.1', '10.0.0.1', true],
    ];
    for (const [a, b, same] of cases) {
        assert.equal(SavedHostRoute.sameEndpoint({host: a, username: 'u'}, {...saved, host: b}), same, `${a} vs ${b}`);
    }
});

test('saved host route: port defaults to 22 and the username is exact', () => {
    const cases = [
        [{host: 'example.com', username: 'u'}, true],
        [{host: 'example.com', port: '22', username: 'u'}, true],
        [{host: 'example.com', port: 2222, username: 'u'}, false],
        [{host: 'example.com', port: 22, username: 'U'}, false],
        [{host: 'example.com', port: 22, username: ' u'}, false],
    ];
    for (const [session, same] of cases) assert.equal(SavedHostRoute.sameEndpoint(session, saved), same, JSON.stringify(session));
});

test('saved host route: every route combination and both spellings', () => {
    const base = {host: 'example.com', port: 22, username: 'u'};
    const routes = [
        {saved: {}, session: {}, same: true},
        {saved: {}, session: {jumpHostId: 'j'}, same: false},
        {saved: {jump_host_id: 'j'}, session: {}, same: false},
        {saved: {jump_host_id: 'j'}, session: {jumpHostId: 'j', viaJump: 'bastion'}, same: true},
        {saved: {jump_host_id: 'j'}, session: {jump_host_id: 'j'}, same: true},
        {saved: {jump_host_id: 'j'}, session: {proxy_jump: {jump_host_id: 'j'}}, same: true},
        {saved: {jump_host_id: 'j'}, session: {jumpHostId: 'k'}, same: false},
        {saved: {socks_proxy_id: 's'}, session: {socksProxyId: 's', viaSocks: true}, same: true},
        {saved: {socks_proxy_id: 's'}, session: {socks_proxy_id: 's'}, same: true},
        {saved: {socks_proxy_id: 's'}, session: {socks_proxy: {socks_proxy_id: 's'}}, same: true},
        {saved: {socks_proxy_id: 's'}, session: {socksProxyId: 't'}, same: false},
        {saved: {socks_proxy_id: 's'}, session: {jumpHostId: 's'}, same: false},
        {saved: {jump_host_id: ''}, session: {jumpHostId: null}, same: true},
    ];
    for (const {saved: route, session, same} of routes) {
        assert.equal(SavedHostRoute.sameEndpoint({...base, ...session}, {...saved, ...route}), same, JSON.stringify({route, session}));
    }
});

test('saved host route: a route used but not saved never matches', () => {
    for (const route of [{viaJump: 'bastion.example'}, {via_jump: true}, {viaSocks: true}, {via_socks: true}]) {
        const session = {host: 'example.com', port: 22, username: 'u', ...route};
        assert.equal(SavedHostRoute.endpointKey(session), null, JSON.stringify(route));
        assert.equal(SavedHostRoute.sameEndpoint(session, saved), false);
        assert.equal(SavedHostRoute.ownerId(session, [saved]), null);
    }
    assert.equal(SavedHostRoute.endpointKey(null), null);
    assert.equal(SavedHostRoute.sameEndpoint(null, null), false);
});

test('saved host route: the owner of a session', () => {
    const hosts = [
        {id: 'older', host: 'nas.example', port: 22, username: 'ops', updated_at: '2026-01-01T00:00:00Z'},
        {id: 'newer', host: 'NAS.example', port: 22, username: 'ops', updated_at: '2026-02-01T00:00:00Z'},
        {id: 'via-jump', host: 'nas.example', port: 22, username: 'ops', jump_host_id: 'bastion'},
        {id: 'other', host: 'other.example', port: 22, username: 'ops'},
    ];
    const cases = [
        [{profileId: 'other', host: 'nas.example', port: 22, username: 'ops'}, 'other'],
        [{profileId: 'unloaded', host: 'nas.example', port: 22, username: 'ops'}, 'unloaded'],
        [{host: 'nas.example.', port: 22, username: 'ops'}, 'newer'],
        [{host: 'nas.example', port: 22, username: 'ops', jumpHostId: 'bastion'}, 'via-jump'],
        [{host: 'nas.example', port: 22, username: 'ops', viaJump: 'bastion.example'}, null],
        [{host: 'nas.example', port: 2222, username: 'ops'}, null],
        [null, null],
    ];
    for (const [session, owner] of cases) assert.equal(SavedHostRoute.ownerId(session, hosts), owner, JSON.stringify(session));
});
