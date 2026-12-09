const test = require('node:test');
const assert = require('node:assert/strict');
const appearance = require('../../static/js/terminal-appearance');

const base = {background: '#182028', foreground: '#eeeeee', cursor: '#ffffff', red: '#cc0000'};
test('custom terminal colors survive a different app theme without changing ANSI colors', () => {
    const settings = {background: '#112233', foreground: '#abcdef', cursor_color: '#fedcba'};
    const result = appearance.resolve(settings, base, 'monospace', 14);
    assert.equal(result.surface, '#112233');
    assert.equal(result.options.theme.foreground, '#abcdef');
    assert.equal(result.options.theme.cursor, '#fedcba');
    assert.equal(result.options.theme.red, base.red);
    assert.equal(base.foreground, '#eeeeee');
    assert.equal(appearance.resolve(settings, {...base, background: '#ffffff'}, 'monospace', 14).surface, '#112233');
});
test('opacity affects only the background surface, not terminal text', () => {
    const result = appearance.resolve({background_opacity: 25}, base, 'monospace', 14);
    assert.equal(result.opacity, .25);
    assert.equal(result.options.theme.background, '#18202800');
    assert.equal(result.options.theme.foreground, base.foreground);
    assert.equal(result.options.allowTransparency, true);
});
test('the transparent background keeps the surface colour for selection and reverse video', () => {
    const custom = appearance.resolve({background: '#f5f5f5'}, base, 'monospace', 14);
    assert.equal(custom.options.theme.background, '#f5f5f500');
    assert.equal(appearance.resolve({}, {...base, background: 'canvas'}, 'monospace', 14).options.theme.background, '#00000000');
});
test('a theme can ask for a minimum contrast and the next theme resets it', () => {
    const paper = appearance.resolve({}, {...base, minimumContrastRatio: 4.5}, 'monospace', 14);
    assert.equal(paper.options.minimumContrastRatio, 4.5);
    assert.equal('minimumContrastRatio' in paper.options.theme, false);
    assert.equal(appearance.resolve({}, base, 'monospace', 14).options.minimumContrastRatio, 1);
});
test('every theme has a clearly visible terminal selection with readable white text', () => {
    const css = ['style.css', 'theme-scenes.css']
        .map(name => require('node:fs').readFileSync(require('node:path').join(__dirname, '../../static/css', name), 'utf8')).join('');
    const luminance = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
        .map(v => (v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4))
        .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
    const contrast = (a, b) => {
        const [dark, light] = [luminance(a), luminance(b)].sort((x, y) => x - y);
        return (light + .05) / (dark + .05);
    };
    const backgrounds = css.match(/--term-background:\s*#/g).length;
    const pairs = [...css.matchAll(/--term-background: (#[\da-f]{6});[^}]*?--term-selection: (#[\da-f]{6});/g)];
    assert.equal(pairs.length, backgrounds);
    for (const [, background, selection] of pairs) {
        assert.ok(contrast(background, selection) >= 3, `${selection} on ${background}`);
        assert.ok(contrast(selection, '#ffffff') >= 4.5, `white on ${selection}`);
    }
});
test('a selection colour of the user keeps the text colours', () => {
    const theme = {...base, selectionForeground: '#ffffff'};
    assert.equal(appearance.resolve({}, theme, 'monospace', 14).options.theme.selectionForeground, '#ffffff');
    const own = appearance.resolve({selection_background: '#ffee88'}, theme, 'monospace', 14).options.theme;
    assert.equal(own.selectionBackground, '#ffee88');
    assert.equal(own.selectionForeground, undefined);
});
test('custom typography survives responsive sizing and reset follows theme defaults', () => {
    const result = appearance.resolve({font_family: 'JetBrains Mono', font_size: 19, line_height: 1.4, letter_spacing: .5, font_weight: 'bold', cursor_style: 'bar', cursor_blink: false}, base, 'Consolas', 12);
    assert.equal(result.options.fontSize, 19);
    assert.equal(result.options.fontFamily, '"JetBrains Mono", monospace');
    assert.equal(result.options.lineHeight, 1.4);
    assert.equal(result.options.letterSpacing, .5);
    assert.equal(result.options.fontWeight, 'bold');
    assert.equal(result.options.cursorStyle, 'bar');
    assert.equal(result.options.cursorBlink, false);
    const reset = appearance.resolve({}, base, 'Consolas', 12);
    assert.equal(reset.options.fontSize, 12);
    assert.equal(reset.options.fontFamily, 'Consolas');
    assert.equal(reset.surface, base.background);
    assert.equal(reset.opacity, 1);
});
test('invalid browser-side values cannot inject CSS or unbounded terminal geometry', () => {
    const result = appearance.resolve({font_family: 'x";url(https://example.com)', background: 'url(x)', font_size: 999, line_height: Infinity, letter_spacing: NaN, background_opacity: -5}, base, 'monospace', 14);
    assert.equal(result.options.fontFamily, 'monospace');
    assert.equal(result.surface, base.background);
    assert.equal(result.options.fontSize, 14);
    assert.equal(result.options.lineHeight, 1);
    assert.equal(result.options.letterSpacing, 0);
    assert.equal(result.opacity, 1);
});

test('theme refresh applies saved typography and colors to existing terminal instances', () => {
    global.window = {addEventListener() {}, TerminalAppearance: appearance};
    require('../../static/js/terminal-manager');
    const manager = window.TerminalManager;
    manager.buildTheme = () => base;
    manager.getMonoFont = () => 'monospace';
    manager.getResponsiveFontSize = () => 12;
    appearance.setPreferences({font_size: 20, font_family: 'Consolas', cursor_style: 'underline', foreground: '#aabbcc'});
    const terminal = {options: {}, rows: 24, refresh() {}};
    manager.terminals = {one: terminal};
    manager.sessionTerminals = {session: ['one']};
    manager.applyThemeToTerminal('session');
    assert.equal(terminal.options.fontSize, 20);
    assert.equal(terminal.options.theme.foreground, '#aabbcc');
    assert.equal(terminal.options.cursorStyle, 'underline');
    appearance.setPreferences({});
    manager.applyThemeToTerminal('session');
    assert.equal(terminal.options.fontSize, 12);
    assert.equal(terminal.options.theme.foreground, base.foreground);
});

test('bundled fonts load both weights once and become usable only after loading', async () => {
    const family = 'WebSSH Hack';
    const calls = [];
    let finish;
    const pending = new Promise(resolve => { finish = resolve; });
    const fonts = {load(spec, sample) { calls.push({spec, sample}); return pending; }};
    assert.equal(appearance.resolve({font_family: family}, base, 'monospace', 14).options.fontFamily, 'monospace');
    const first = appearance.loadFont(family, fonts);
    const second = appearance.loadFont(family, fonts);
    assert.equal(first, second);
    assert.equal(calls.length, 2);
    assert.match(calls[0].spec, /^400 /);
    assert.match(calls[1].spec, /^700 /);
    finish([{}]);
    assert.equal(await first, true);
    assert.equal(appearance.resolve({font_family: family}, base, 'monospace', 14).options.fontFamily, '"WebSSH Hack", monospace');
    await appearance.loadFont(family, fonts);
    assert.equal(calls.length, 2);
});

test('failed bundled font loads remain on fallback and can be retried', async () => {
    const family = 'WebSSH Fira Mono';
    assert.equal(await appearance.loadFont(family, {load: () => Promise.reject(new Error('offline'))}), false);
    assert.equal(appearance.resolve({font_family: family}, base, 'Consolas', 14).options.fontFamily, 'Consolas');
    assert.equal(await appearance.loadFont(family, {load: () => Promise.resolve([])}), false);
    assert.equal(await appearance.loadFont(family, {load: () => Promise.resolve([{}])}), true);
});

test('font cache reloads invalidated faces and shares retries without losing bold coverage', async () => {
    const vm = require('node:vm');
    const fs = require('node:fs');
    const context = {module: {exports: {}}, setTimeout, clearTimeout};
    vm.runInNewContext(fs.readFileSync(require.resolve('../../static/js/terminal-appearance'), 'utf8'), context);
    const api = context.module.exports;
    const loaded = new Set();
    const calls = [];
    const fontSet = {
        check(spec) { return loaded.has(spec); },
        async load(spec) { calls.push(spec); loaded.add(spec); return [{}]; },
    };
    for (const family of ['WebSSH Hack', 'WebSSH Nerd Symbols']) {
        await api.loadFont(family, fontSet);
        const before = calls.length;
        await api.loadFont(family, fontSet);
        assert.equal(calls.length, before);
        loaded.delete(`${family === 'WebSSH Hack' ? 700 : 400} 14px "${family}"`);
        const first = api.loadFont(family, fontSet);
        const second = api.loadFont(family, fontSet);
        assert.equal(first, second);
        assert.equal(await first, true);
        assert.equal(calls.length - before, family === 'WebSSH Hack' ? 2 : 1);
    }
});

test('custom font names never trigger font discovery or URL fetching', async () => {
    const fonts = {load() { throw new Error('Must not query local fonts'); }};
    for (const family of ['Consolas', 'theme', 'https://example.com/font.woff2', '";url(x)', '__proto__']) {
        assert.equal(await appearance.loadFont(family, fonts), true);
    }
    assert.equal(await appearance.loadFont('WebSSH Source Code Pro', null), false);
});

test('terminal fonts stay deferred until a terminal exists and share pending loads', async () => {
    const vm = require('node:vm');
    const fs = require('node:fs');
    const calls = [];
    let complete;
    const bytes = new Promise(resolve => { complete = resolve; });
    const context = {
        module: {exports: {}}, setTimeout, clearTimeout,
        document: {body: {dataset: {}}, addEventListener() {}, fonts: {
            load(spec) { calls.push(spec); return bytes; },
        }},
    };
    vm.runInNewContext(fs.readFileSync(require.resolve('../../static/js/terminal-appearance'), 'utf8'), context);
    const api = context.module.exports;
    api.setPreferences({font_family: 'WebSSH Hack'});
    let refreshes = 0;
    const manager = {
        terminals: {}, buildTheme: () => base, getMonoFont: () => 'monospace',
        getResponsiveFontSize: () => 14, applyThemeToAll() { refreshes++; },
    };
    await api.loadForTerminal(manager);
    assert.deepEqual(calls, []);
    manager.terminals.restored = {options: {fontFamily: 'monospace'}};
    const first = api.loadForTerminal(manager);
    const second = api.loadForTerminal(manager);
    assert.equal(first, second);
    assert.equal(calls.length, 3);
    assert.match(calls[2], /WebSSH Nerd Symbols/);
    // A newly created terminal starts with the current fallback until fonts arrive.
    assert.equal(refreshes, 0);
    complete([{}]);
    await first;
    await second;
    assert.equal(refreshes, 1);
    assert.match(api.resolve(api.getPreferences(), base, 'monospace', 14).options.fontFamily, /WebSSH Hack.*WebSSH Nerd Symbols/);
    api.setPreferences({});
    await api.loadForTerminal(manager);
});

test('preview contains Nerd Font icons from both Unicode private-use planes', () => {
    assert.match(appearance.samples.shell, /\uf07b/);
    assert.match(appearance.samples.characters, /\u{f0004}/u);
});

test('slow font loading times out without blocking, then recovers when bytes arrive', async () => {
    const vm = require('node:vm');
    const fs = require('node:fs');
    let timeout;
    const context = {module: {exports: {}}, setTimeout(callback) { timeout = callback; }, clearTimeout() {}};
    vm.runInNewContext(fs.readFileSync(require.resolve('../../static/js/terminal-appearance'), 'utf8'), context);
    const api = context.module.exports;
    let complete;
    const bytes = new Promise(resolve => { complete = resolve; });
    const family = 'WebSSH Source Code Pro';
    const request = api.loadFont(family, {load: () => bytes});
    timeout();
    assert.equal(await request, false);
    assert.equal(api.resolve({font_family: family}, base, 'monospace', 14).options.fontFamily, 'monospace');
    complete([{}]);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(api.resolve({font_family: family}, base, 'monospace', 14).options.fontFamily, '"WebSSH Source Code Pro", monospace');
});

test('shared PUA icons also protect theme and unpatched local fonts without replacing text', async () => {
    const fs = require('node:fs');
    const css = fs.readFileSync('static/vendor/terminal-fonts/fonts.css', 'utf8');
    assert.match(css, /unicode-range: U\+E000-F8FF, U\+F0000-FFFFD, U\+100000-10FFFD/);
    const calls = [];
    await appearance.loadFont('WebSSH Nerd Symbols', {load(spec) { calls.push(spec); return Promise.resolve([{}]); }});
    assert.equal(calls.length, 1);
    for (const family of ['Fira Mono', 'WebSSH Fira Mono', 'theme']) {
        const result = appearance.resolve({font_family: family}, base, 'Consolas, monospace', 14);
        assert.equal(result.options.fontFamily, `${family === 'theme' ? 'Consolas' : `"${family}"`}, "WebSSH Nerd Symbols", monospace`);
    }
});

test('live font changes wait for xterm cell measurement before resizing the server PTY', () => {
    const manager = window.TerminalManager;
    const saved = Object.fromEntries(['updateAppearanceSurface', 'applyThemeToTerminal', 'fitAndSyncVisibleTerminals', 'sessionTerminals'].map(key => [key, manager[key]]));
    const frames = [];
    const events = [];
    global.requestAnimationFrame = callback => frames.push(callback);
    manager.sessionTerminals = {live: ['live']};
    manager.updateAppearanceSurface = () => {};
    manager.applyThemeToTerminal = () => {
        events.push('font changed');
        requestAnimationFrame(() => events.push('cells measured'));
    };
    global.SessionManager = {getSession: id => ({connected: id === 'live'})};
    manager.fitAndSyncVisibleTerminals = ({isConnected}) => {
        assert.equal(isConnected('live'), true);
        assert.equal(isConnected('closed'), false);
        events.push('server resized');
    };
    try {
        manager.applyThemeToAll();
        frames.shift()();
        assert.deepEqual(events, ['font changed']);
        while (frames.length) frames.shift()();
        assert.deepEqual(events, ['font changed', 'cells measured', 'server resized']);
    } finally {
        Object.assign(manager, saved);
        delete global.requestAnimationFrame;
        delete global.SessionManager;
    }
});

test('a theme font that loads after the icon font has the cells measured again', async () => {
    const vm = require('node:vm');
    const fs = require('node:fs');
    const ready = new Set(['WebSSH Nerd Symbols']);
    const context = {
        module: {exports: {}}, setTimeout, clearTimeout,
        document: {body: {dataset: {}}, addEventListener() {}, fonts: {
            load: () => Promise.resolve([{}]),
            forEach(callback) {
                for (const family of ['WebSSH Nerd Symbols', 'WebSSH JetBrains Mono', 'WebSSH Hack']) {
                    callback({family: `"${family}"`, status: ready.has(family) ? 'loaded' : 'loading'});
                }
            },
        }},
    };
    vm.runInNewContext(fs.readFileSync(require.resolve('../../static/js/terminal-appearance'), 'utf8'), context);
    const api = context.module.exports;
    await api.loadFont('WebSSH Nerd Symbols', context.document.fonts);
    const mono = "'WebSSH JetBrains Mono', Consolas, monospace";
    const family = api.resolve({}, base, mono, 14).options.fontFamily;
    const events = [];
    const manager = {
        terminals: {live: {options: {fontFamily: family}}}, buildTheme: () => base, getMonoFont: () => mono,
        getResponsiveFontSize: () => 14,
        applyThemeToAll() { events.push('theme'); },
        refreshFontMetrics() { events.push('measure'); },
    };
    await api.loadForTerminal(manager);
    assert.deepEqual(events, ['measure']);
    // Nothing new is ready: no second measurement.
    await api.loadForTerminal(manager);
    assert.deepEqual(events, ['measure']);
    // The theme font arrives under the same family string.
    ready.add('WebSSH JetBrains Mono');
    await api.loadForTerminal(manager);
    assert.deepEqual(events, ['measure', 'measure']);
    // A font only the preview uses is not part of the live family.
    ready.add('WebSSH Hack');
    await api.loadForTerminal(manager);
    assert.deepEqual(events, ['measure', 'measure']);
});

test('measuring font cells again keeps the family and fits without forcing a PTY resize', () => {
    const manager = window.TerminalManager;
    const saved = Object.fromEntries(['terminals', 'fitAndSyncVisibleTerminals'].map(key => [key, manager[key]]));
    const frames = [];
    const families = [];
    global.requestAnimationFrame = callback => frames.push(callback);
    const options = {};
    Object.defineProperty(options, 'fontFamily', {
        get() { return families.at(-1); },
        set(value) { families.push(value); },
    });
    families.push('"WebSSH Hack", monospace');
    manager.terminals = {live: {options}};
    let fit;
    manager.fitAndSyncVisibleTerminals = value => { fit = value; };
    try {
        manager.refreshFontMetrics();
        assert.deepEqual(families, ['"WebSSH Hack", monospace', '"WebSSH Hack", monospace, monospace', '"WebSSH Hack", monospace']);
        assert.equal(fit, undefined);
        frames.shift()();
        assert.notEqual(fit, undefined);
        assert.notEqual(fit.force, true);
    } finally {
        Object.assign(manager, saved);
        delete global.requestAnimationFrame;
    }
});

test('a slow theme font does not hold back the chosen font', async () => {
    const vm = require('node:vm');
    const fs = require('node:fs');
    const ready = new Set();
    const context = {
        module: {exports: {}}, setTimeout() {}, clearTimeout() {},
        document: {body: {dataset: {}}, addEventListener() {}, fonts: {
            // The theme font never arrives; every other face loads at once.
            load(spec) {
                if (spec.includes('WebSSH JetBrains Mono')) return new Promise(() => {});
                ready.add(spec.match(/"([^"]+)"/)[1]);
                return Promise.resolve([{}]);
            },
            forEach(callback) {
                for (const family of ready) callback({family, status: 'loaded'});
            },
        }},
    };
    vm.runInNewContext(fs.readFileSync(require.resolve('../../static/js/terminal-appearance'), 'utf8'), context);
    const api = context.module.exports;
    const mono = "'WebSSH JetBrains Mono', Consolas, monospace";
    // The saved font is not loaded yet, so the terminal still shows the theme font.
    api.setPreferences({font_family: 'WebSSH Hack'});
    const events = [];
    const manager = {
        terminals: {live: {options: {fontFamily: mono}}}, buildTheme: () => base, getMonoFont: () => mono,
        getResponsiveFontSize: () => 14,
        applyThemeToAll() { events.push('theme'); },
        refreshFontMetrics() { events.push('measure'); },
    };
    api.loadForTerminal(manager);
    for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(events, ['theme']);
    assert.match(api.resolve(api.getPreferences(), base, mono, 14).options.fontFamily, /^"WebSSH Hack", "WebSSH Nerd Symbols"/);
});
