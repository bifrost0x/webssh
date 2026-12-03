const assert = require('node:assert/strict');
const test = require('node:test');
const http = require('../../static/js/http-client');

function page(values = {}) {
    return {querySelector: selector => {
        const name = selector.match(/meta\[name="([^"]+)"\]/)?.[1];
        return Object.hasOwn(values, name) ? {content: values[name]} : null;
    }};
}

function recorder(response = {json: async () => ({ok: true})}) {
    const calls = [];
    return {calls, fetch: async (url, init) => { calls.push({url, init}); return response; }};
}

test('requests go below the application root with the CSRF token of the page', async () => {
    const {calls, fetch} = recorder();
    const document = page({'app-root': '/webssh/', 'csrf-token': 'token-1'});
    await http.send('/api/account/state', {document, fetch});
    assert.equal(calls[0].url, '/webssh/api/account/state');
    assert.deepEqual(calls[0].init, {method: 'GET', credentials: 'same-origin', headers: {Accept: 'application/json', 'X-CSRFToken': 'token-1'}});
    await http.send('/api/x', {document: page(), fetch});
    assert.equal(calls[1].url, '/api/x');
    assert.equal(calls[1].init.headers['X-CSRFToken'], '');
});

test('object bodies are sent as JSON with POST unless a method is given', async () => {
    const {calls, fetch} = recorder();
    const document = page({'csrf-token': 't'});
    await http.send('/api/a', {body: {name: 'x', list: [1]}, document, fetch});
    await http.send('/api/b', {method: 'PUT', body: [1, 2], document, fetch, cache: 'no-store'});
    await http.send('/api/c', {method: 'DELETE', document, fetch});
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.body, '{"name":"x","list":[1]}');
    assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
    assert.equal(calls[1].init.method, 'PUT');
    assert.equal(calls[1].init.body, '[1,2]');
    assert.equal(calls[1].init.cache, 'no-store');
    assert.equal(calls[2].init.method, 'DELETE');
    assert.equal(Object.hasOwn(calls[2].init, 'body'), false);
    assert.equal(Object.hasOwn(calls[2].init.headers, 'Content-Type'), false);
});

test('other bodies pass unchanged and headers cannot replace the CSRF token or the credentials mode', async () => {
    const {calls, fetch} = recorder();
    const form = new URLSearchParams({a: '1'});
    await http.send('/api/form', {body: form, headers: {'X-CSRFToken': 'forged', 'X-Extra': '1'}, credentials: 'include', document: page({'csrf-token': 'real'}), fetch});
    assert.equal(calls[0].init.body, form);
    assert.equal(calls[0].init.headers['X-CSRFToken'], 'real');
    assert.equal(calls[0].init.headers['X-Extra'], '1');
    assert.equal(calls[0].init.credentials, 'same-origin');
    assert.equal(Object.hasOwn(calls[0].init.headers, 'Content-Type'), false);
});

test('paths that could leave the origin are refused before anything is sent', () => {
    const {calls, fetch} = recorder();
    for (const path of ['https://evil.example/api', '//evil.example/api', 'api/relative', '/\\evil.example', '', null, undefined, 42]) {
        assert.throws(() => http.send(path, {document: page({'csrf-token': 't'}), fetch}), TypeError, String(path));
    }
    assert.equal(calls.length, 0);
});

test('json() returns null for a body that is not JSON', async () => {
    assert.deepEqual(await http.json({json: async () => ({code: 'x'})}), {code: 'x'});
    assert.equal(await http.json({json: async () => { throw new SyntaxError('html'); }}), null);
});

test('appRoot and csrfToken read the page metadata', () => {
    assert.equal(http.appRoot(page({'app-root': '/prefix'})), '/prefix');
    assert.equal(http.appRoot(page({'app-root': '/'})), '');
    assert.equal(http.appRoot(page()), '');
    assert.equal(http.csrfToken(page({'csrf-token': 'abc'})), 'abc');
});
