const { test, expect } = require('playwright/test');
const { login, assertNoExternalRequests } = require('./helpers');
const { seedLinuxSession } = require('./session-workspace-fixture');

test.use({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 4 / 3,
});

async function setFontTestPreferences(page, settings) {
    const result = await page.evaluate(async appearance => {
        const response = await fetch('/api/account/preferences', {
            method: 'POST',
            headers: {'Content-Type': 'application/json', 'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content},
            body: JSON.stringify({terminal_appearance: appearance}),
        });
        const result = await response.json();
        if (response.ok) window.TerminalAppearance.setPreferences(result.settings.terminal_appearance);
        return response.ok;
    }, settings);
    expect(result).toBe(true);
}

async function checkLiveFontChange({page}, delaySymbols = false) {
    let releaseSymbols;
    let symbolRequests = 0;
    if (delaySymbols) {
        const released = new Promise(resolve => { releaseSymbols = resolve; });
        await page.route('**/NerdSymbols-Regular.woff2', async route => {
            symbolRequests++;
            await released;
            await route.continue();
        });
    }
    await login(page);
    await setFontTestPreferences(page, {foreground: '#dce8f4', background: '#142536', background_opacity: 45, cursor_style: 'bar', cursor_blink: false});
    try {
        await seedLinuxSession(page, {useTmux: true, initialLiveOutput: '\r\n'});
        await expect.poll(() => page.evaluate(() => TerminalManager.terminalReady['workspace-linux'])).toBe(true);
        // The session tools opened with the session; the terminal is fitted once
        // they have their place, 360 ms after that.
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 500)));
        // Session creation coalesces its first PTY fit. Let that initialization
        // finish before observing whether an unselected font preview resizes it.
        await expect.poll(() => page.evaluate(() => {
            const term = TerminalManager.terminals['workspace-linux'];
            const size = TerminalManager.syncedSizes['workspace-linux'];
            return TerminalManager.fitSyncTimer === null
                && size?.cols === term.cols && size?.rows === term.rows;
        })).toBe(true);
        // The first fit can finish while the lazy symbol font is still in flight.
        // Finish that initialization before recording the preview-only interval.
        const initialResizes = await page.evaluate(() => window.__workspaceEvents.filter(e => e.event === 'ssh_resize').length);
        if (delaySymbols) {
            await expect.poll(() => symbolRequests).toBe(1);
            expect(await page.evaluate(() => TerminalManager.terminals['workspace-linux'].options.fontFamily))
                .not.toContain('"WebSSH Nerd Symbols"');
        }
        releaseSymbols?.();
        await page.evaluate(async () => {
            await TerminalAppearance.loadForTerminal(TerminalManager);
            await document.fonts.ready;
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        });
        await expect.poll(() => page.evaluate(() => {
            const term = TerminalManager.terminals['workspace-linux'];
            const size = TerminalManager.syncedSizes['workspace-linux'];
            return term.options.fontFamily.includes('"WebSSH Nerd Symbols"')
                && TerminalManager.fitSyncTimer === null
                && size?.cols === term.cols && size?.rows === term.rows;
        })).toBe(true);
        if (delaySymbols) {
            expect(await page.evaluate(() => window.__workspaceEvents.filter(e => e.event === 'ssh_resize').length))
                .toBeGreaterThan(initialResizes);
        }
        await page.evaluate(async () => {
            const term = TerminalManager.terminals['workspace-linux'];
            window.__fontTerminalRef = term;
            window.__fontOldSize = {cols: term.cols, rows: term.rows};
            const history = Array.from({length: 150}, (_, i) => `history-${i}`).join('\r\n');
            await new Promise(resolve => TerminalManager.writeOutput('workspace-linux', history + '\r\n\x1b[?1049h\x1b[H\x1b[?2004h\x1b[?1h\x1b[38;2;123;45;67m\uf07b app.py\x1b[0m', null, resolve));
            window.__workspaceEvents = [];
        });
        await page.locator('#terminalAppearanceBtn').click();
        await page.locator('[name="terminalFontPreset"][value="WebSSH Fira Mono"]').check();
        await expect(page.locator('#terminalFontStatus')).not.toContainText('Loading');
        await page.evaluate(async () => {
            await document.fonts.ready;
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        });
        expect(await page.evaluate(() => window.__workspaceEvents.filter(e => e.event === 'ssh_resize'))).toEqual([]);
        expect(await page.evaluate(() => TerminalAppearance.getPreferences().font_family)).toBeUndefined();
        await page.locator('#terminalFontSize').fill('22');
        await page.locator('#terminalLineHeight').fill('1.3');
        await page.locator('#terminalAppearanceSave').click();
        await expect.poll(() => page.evaluate(() => TerminalAppearance.getPreferences().font_size)).toBe(22);
        await expect.poll(() => page.evaluate(() => {
            const term = TerminalManager.terminals['workspace-linux'];
            const resize = window.__workspaceEvents.filter(e => e.event === 'ssh_resize').at(-1)?.payload;
            return resize?.cols === term.cols && resize?.rows === term.rows && term.rows < window.__fontOldSize.rows;
        })).toBe(true);
        const state = await page.evaluate(() => {
            const term = TerminalManager.terminals['workspace-linux'];
            const baseline = new Terminal({allowProposedApi: true});
            const baselineUnicode = baseline.unicode.activeVersion;
            baseline.dispose();
            const history = Array.from({length: term.buffer.normal.length}, (_, i) => term.buffer.normal.getLine(i).translateToString(true)).join('\n');
            return {same: term === window.__fontTerminalRef, unicode: term.unicode.activeVersion, baselineUnicode,
                screen: term.buffer.active.type, text: term.buffer.active.getLine(0).translateToString(true),
                ansi: term.buffer.active.getLine(0).getCell(0).getFgColor(), history,
                paste: term.modes.bracketedPasteMode, cursorKeys: term.modes.applicationCursorKeysMode,
                family: term.options.fontFamily, foreground: term.options.theme.foreground,
                cursor: term.options.cursorStyle, blink: term.options.cursorBlink,
                opacity: TerminalAppearance.getPreferences().background_opacity};
        });
        expect(state).toMatchObject({same: true, unicode: state.baselineUnicode, screen: 'alternate', text: '\uf07b app.py',
            ansi: 0x7b2d43, paste: true, cursorKeys: true, foreground: '#dce8f4', cursor: 'bar', blink: false, opacity: 45});
        expect(state.family).toBe('"WebSSH Fira Mono", "WebSSH Nerd Symbols", monospace');
        expect(state.history).toContain('history-0');
        expect(state.history).toContain('history-149');
        await page.locator('[data-close-terminal-appearance]').last().click();
        await page.locator('#terminal-workspace-linux textarea').press('ArrowUp');
        await expect.poll(() => page.evaluate(() => window.__workspaceEvents.filter(e => e.event === 'ssh_input').map(e => e.payload.data).join(''))).toContain('\x1bOA');
        await page.evaluate(() => new Promise(resolve => TerminalManager.writeOutput('workspace-linux', '\x1b[?1049l', null, resolve)));
        expect(await page.evaluate(() => TerminalManager.terminals['workspace-linux'].buffer.active.type)).toBe('normal');
        await assertNoExternalRequests(page);
    } finally {
        releaseSymbols?.();
        await setFontTestPreferences(page, {});
    }
}

test('font changes preserve the live TUI, input modes, scrollback and existing colours while resizing the PTY',
    async ({page}) => checkLiveFontChange({page}));

test('font changes preserve the live TUI after the initial symbol font arrives late',
    async ({page}) => checkLiveFontChange({page}, true));

test('the terminal is refitted when its theme font loads after the icon font', async ({page}) => {
    // A fallback with other metrics than the theme font, the same on every machine.
    await page.addInitScript(() => {
        const fallback = new FontFace('Consolas', 'url(/static/vendor/terminal-fonts/Hack-Regular.woff2)', {sizeAdjust: '85%'});
        document.fonts.add(fallback);
        fallback.load();
    });
    let release;
    const released = new Promise(resolve => { release = resolve; });
    await page.route(/JetBrainsMono-(Regular|Bold)\.woff2/, async route => {
        await released;
        await route.continue();
    });
    const symbols = page.waitForResponse(/NerdSymbols-Regular\.woff2/);
    await login(page);
    await seedLinuxSession(page, {initialLiveOutput: '\r\n'});
    await expect.poll(() => page.evaluate(() => TerminalManager.terminalReady['workspace-linux'])).toBe(true);
    await symbols;
    const themeFontLoaded = () => page.evaluate(() => [...document.fonts].some(face => (
        face.family.replace(/^["']|["']$/g, '') === 'WebSSH JetBrains Mono' && face.status === 'loaded'
    )));
    expect(await themeFontLoaded()).toBe(false);
    release();
    await expect.poll(themeFontLoaded).toBe(true);
    // Wait until the row count holds still across two frames.
    await page.evaluate(() => document.fonts.ready);
    let rows;
    await expect.poll(async () => {
        const next = await page.evaluate(() => new Promise(resolve => requestAnimationFrame(
            () => requestAnimationFrame(() => resolve(TerminalManager.terminals['workspace-linux'].rows)),
        )));
        const stable = next === rows;
        rows = next;
        return stable;
    }).toBe(true);
    // Measuring the cells again with every face loaded keeps the size, and
    // the server PTY has that size.
    const after = await page.evaluate(() => {
        const terminal = TerminalManager.terminals['workspace-linux'];
        const family = terminal.options.fontFamily;
        terminal.options.fontFamily = 'monospace';
        terminal.options.fontFamily = family;
        TerminalManager.fitTerminal('workspace-linux');
        return {rows: terminal.rows, cols: terminal.cols, synced: TerminalManager.syncedSizes['workspace-linux']};
    });
    expect(after.rows).toBe(rows);
    expect(after.synced).toEqual({rows: after.rows, cols: after.cols});
});

test('failed font downloads and cancelled previews leave existing terminal input and settings usable', async ({page}) => {
    await page.route('**/static/vendor/terminal-fonts/*.woff2', route => route.abort());
    await login(page);
    await setFontTestPreferences(page, {font_family: 'Consolas', font_size: 15});
    try {
        await seedLinuxSession(page);
        await expect.poll(() => page.evaluate(() => TerminalManager.terminalReady['workspace-linux'])).toBe(true);
        const originalFamily = await page.evaluate(() => TerminalManager.terminals['workspace-linux'].options.fontFamily);
        await page.locator('#terminalAppearanceBtn').click();
        await page.locator('[name="terminalFontPreset"][value="WebSSH Hack"]').check();
        await expect(page.locator('#terminalFontStatus')).toContainText(/unavailable/i);
        await page.locator('[data-close-terminal-appearance]').last().click();
        expect(await page.evaluate(() => TerminalManager.terminals['workspace-linux'].options.fontFamily)).toBe(originalFamily);
        expect(await page.evaluate(() => TerminalAppearance.getPreferences().font_family)).toBe('Consolas');
        await page.locator('#terminal-workspace-linux textarea').pressSequentially('echo retained');
        await page.locator('#terminal-workspace-linux textarea').press('Enter');
        await expect.poll(() => page.evaluate(() => window.__workspaceEvents.filter(e => e.event === 'ssh_input').map(e => e.payload.data).join(''))).toContain('echo retained\r');
        await assertNoExternalRequests(page);
    } finally {
        await setFontTestPreferences(page, {});
    }
});
