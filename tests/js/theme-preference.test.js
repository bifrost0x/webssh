const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('static/js/theme-preference.js', 'utf8');

function createBody(attributes) {
    const values = new Map(Object.entries(attributes));
    return {
        getAttribute(name) { return values.get(name) ?? null; },
        hasAttribute(name) { return values.has(name); },
        setAttribute(name, value) { values.set(name, value); },
    };
}

test('the preferred background is available while the document is still loading', () => {
    const body = createBody({
        'data-theme': 'glass',
        'data-use-theme-preference': '',
        'data-defer-theme-background': '',
    });
    const window = {
        addEventListener() { throw new Error('background must not wait for load'); },
        requestIdleCallback() { throw new Error('background must not wait for idle'); },
        localStorage: { getItem() { return 'paper'; }, setItem() {} },
    };
    vm.runInContext(source, vm.createContext({document: {body, readyState: 'loading'}, window}));
    assert.equal(body.getAttribute('data-theme'), 'paper');
    assert.equal(body.hasAttribute('data-theme-background-ready'), true);
});

test('ordinary pages keep their theme background behavior unchanged', () => {
    const body = createBody({
        'data-theme': 'glass',
        'data-use-theme-preference': '',
    });
    let loadListenerAdded = false;
    const window = {
        addEventListener() { loadListenerAdded = true; },
        localStorage: {
            getItem() { return 'noir'; },
            setItem() {},
        },
    };

    vm.runInContext(
        source,
        vm.createContext({ document: { body, readyState: 'loading' }, window }),
    );

    assert.equal(body.getAttribute('data-theme'), 'noir');
    assert.equal(loadListenerAdded, false);
    assert.equal(body.hasAttribute('data-theme-background-ready'), false);
});

for (const stored of [null, 'not-a-theme', '<script>alert(1)</script>']) {
    test(`invalid or missing preference keeps the server theme (${stored})`, () => {
        const body = createBody({'data-theme': 'glass', 'data-use-theme-preference': '', 'data-defer-theme-background': ''});
        const window = {localStorage: {getItem() { return stored; }, setItem() {}}};
        vm.runInContext(source, vm.createContext({document: {body}, window}));
        assert.equal(body.getAttribute('data-theme'), 'glass');
        assert.equal(body.hasAttribute('data-theme-background-ready'), true);
    });
}

test('blocked browser storage does not prevent the background or preference API', () => {
    const body = createBody({'data-theme': 'glass', 'data-use-theme-preference': '', 'data-defer-theme-background': ''});
    const window = {get localStorage() { throw new Error('Storage blocked'); }};
    vm.runInContext(source, vm.createContext({document: {body}, window}));
    assert.equal(body.getAttribute('data-theme'), 'glass');
    assert.equal(body.hasAttribute('data-theme-background-ready'), true);
    assert.equal(window.ThemePreference.store('paper'), false);
    assert.equal(window.ThemePreference.read(), null);
});

test('server-selected password-change theme wins over a stored preference', () => {
    const body = createBody({'data-theme': 'retro', 'data-defer-theme-background': ''});
    const window = {localStorage: {getItem() { return 'paper'; }}};
    vm.runInContext(source, vm.createContext({document: {body}, window}));
    assert.equal(body.getAttribute('data-theme'), 'retro');
    assert.equal(body.hasAttribute('data-theme-background-ready'), true);
});

test('loading the helper without a body still exposes its validation API', () => {
    const window = {};
    vm.runInContext(source, vm.createContext({document: {body: null}, window}));
    assert.equal(window.ThemePreference.isValid('paper'), true);
    assert.equal(window.ThemePreference.isValid('invalid'), false);
});

for (const theme of ['glass', 'werkbank', 'arctic-ice', 'volt', 'letterpress']) {
    test(`saved ${theme} preference remains distinct and is never migrated`, () => {
        const body = createBody({'data-theme': 'glass', 'data-use-theme-preference': ''});
        let writes = 0;
        const window = {localStorage: {getItem: () => theme, setItem: () => writes++}};
        vm.runInContext(source, vm.createContext({document: {body}, window}));
        assert.equal(body.getAttribute('data-theme'), theme);
        assert.equal(writes, 0);
        assert.equal(window.ThemePreference.isValid(theme), true);
    });
}

function customPage(attributes, stored) {
    const properties = new Map();
    const values = new Map(Object.entries(attributes));
    const body = {
        style: {setProperty: (name, value) => properties.set(name, value), removeProperty: name => properties.delete(name)},
        getAttribute: name => values.get(name) ?? null,
        hasAttribute: name => values.has(name),
        setAttribute: (name, value) => values.set(name, value),
        removeAttribute: name => values.delete(name),
    };
    const storage = new Map(Object.entries(stored));
    const window = {localStorage: {
        getItem: key => storage.get(key) ?? null,
        setItem: (key, value) => storage.set(key, value),
        removeItem: key => storage.delete(key),
    }};
    vm.runInContext(source, vm.createContext({document: {body}, window}));
    return {body, properties, storage, api: window.ThemePreference};
}

const {COLORS} = customPage({'data-theme': 'glass'}, {}).api;
const custom = (base, changes = {}) => JSON.stringify({
    id: 'aaaaaaaa', name: 'Mine', base, colors: {...Object.fromEntries(COLORS.map(name => [name, '#102030'])), ...changes},
});

test('the server and the browser know the same theme colours', () => {
    const go = fs.readFileSync('internal/settings/themes.go', 'utf8').match(/ThemeColours = \[\]string\{([^}]*)\}/)[1];
    assert.deepEqual([...go.matchAll(/"(\w+)"/g)].map(match => match[1]), [...COLORS]);
});

test('a signed-in page shows the saved custom theme and remembers it for the sign-in page', () => {
    const page = customPage({'data-theme': 'noir', 'data-saved-custom-theme': custom('noir', {accent: '#ffee88'})}, {});
    assert.equal(page.body.getAttribute('data-custom-theme'), 'aaaaaaaa');
    assert.equal(page.properties.get('--ct-text-secondary'), '#102030');
    assert.equal(page.properties.get('--ct-accent-text'), '#000000');
    assert.equal(page.storage.get('websshTheme'), 'noir');
    assert.doesNotMatch(page.storage.get('websshCustomTheme'), /Mine/);
    const login = customPage({'data-theme': 'glass', 'data-use-theme-preference': ''},
        {websshTheme: 'noir', websshCustomTheme: page.storage.get('websshCustomTheme')});
    assert.equal(login.body.getAttribute('data-theme'), 'noir');
    assert.equal(login.properties.get('--ct-accent'), '#ffee88');
    login.api.show(login.body, 'noir', null);
    assert.equal(login.body.hasAttribute('data-custom-theme'), false);
    assert.equal(login.properties.size, 0);
});

test('a built-in theme on the server ends the custom theme of the browser', () => {
    const page = customPage({'data-theme': 'noir', 'data-saved-custom-theme': 'null'}, {websshCustomTheme: custom('noir')});
    assert.equal(page.body.hasAttribute('data-custom-theme'), false);
    assert.equal(page.storage.has('websshCustomTheme'), false);
});

test('stored custom themes with another base or anything but plain colours are ignored', () => {
    for (const stored of [custom('solar'), custom('noir', {text: 'url(//x)'}), custom('noir', {text: undefined}), '{', 'null']) {
        const page = customPage({'data-theme': 'noir'}, {websshCustomTheme: stored});
        assert.equal(page.body.hasAttribute('data-custom-theme'), false, stored.slice(0, 60));
        assert.equal(page.properties.size, 0);
    }
});
