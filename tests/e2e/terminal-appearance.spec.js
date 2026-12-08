const {test, expect} = require('playwright/test');
const {login, openWorkspace, assertNoExternalRequests, reviewScreenshot} = require('./helpers');

test('overview defers terminal fonts until the appearance preview opens', async ({page}) => {
    const fonts = [];
    page.on('request', request => {
        if (request.url().includes('/static/vendor/terminal-fonts/') && request.url().includes('.woff2')) fonts.push(request.url());
    });
    await login(page, 'e2e_admin', {workspace: false});
    await expect(page.locator('#overviewHostList .od-host .od-connect').first()).toBeVisible();
    // Include the load event and a paint after all DOMContentLoaded consumers.
    await page.waitForLoadState('load');
    await page.evaluate(() => new Promise(requestAnimationFrame));
    expect(fonts).toEqual([]);
    await openWorkspace(page);
    await page.locator('#terminalAppearanceBtn').click();
    await expect.poll(() => fonts.some(url => url.includes('NerdSymbols-Regular.woff2'))).toBe(true);
    await expect.poll(() => page.evaluate(() => (
        document.fonts.check('14px "WebSSH Nerd Symbols"', '\uf07b')
    ))).toBe(true);
    await assertNoExternalRequests(page);
});

test('restored terminals load their saved fonts on demand without losing output', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    try {
        await page.evaluate(async () => {
            const response = await fetch('/api/account/preferences', {
                method: 'POST', headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content,
                },
                body: JSON.stringify({terminal_appearance: {font_family: 'WebSSH Hack'}}),
            });
            if (!response.ok) throw new Error('Fixture preferences failed');
            const seeded = await new Promise(resolve => window.socket.emit('e2e_workspace_restore', {count: 1}, resolve));
            if (!seeded.ok) throw new Error('Fixture restoration failed');
        });
        await page.reload();
        await expect.poll(() => page.evaluate(() => Object.values(TerminalManager.terminals).length)).toBe(1);
        await expect.poll(() => page.evaluate(() => Object.values(TerminalManager.terminals)[0]?.options.fontFamily))
            .toBe('"WebSSH Hack", "WebSSH Nerd Symbols", monospace');
        // A terminal restored behind another view replays once it is shown.
        await openWorkspace(page);
        await expect.poll(() => page.evaluate(() => {
            const buffer = Object.values(TerminalManager.terminals)[0].buffer.active;
            return Array.from({length: buffer.length}, (_, index) => buffer.getLine(index)?.translateToString(true)).join('');
        })).toContain('restore fixture ready');
        await assertNoExternalRequests(page);
    } finally {
        await page.evaluate(async () => {
            await new Promise(resolve => window.socket.emit('e2e_workspace_restore', {count: 0}, resolve));
            await fetch('/api/account/preferences', {
                method: 'POST', headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content,
                },
                body: JSON.stringify({terminal_appearance: {}}),
            });
        });
    }
});

test('appearance fonts survive preview rebuilds, resizing and reopening without request loops', async ({page}) => {
    const fonts = [];
    page.on('request', request => {
        if (request.url().includes('/static/vendor/terminal-fonts/') && request.url().includes('.woff2')) fonts.push(request.url());
    });
    await login(page);
    const modal = page.locator('#terminalAppearanceModal');
    for (const family of ['WebSSH Hack', 'WebSSH Fira Mono']) {
        await page.setViewportSize({width: 1440, height: 900});
        await page.locator('#terminalAppearanceBtn').click();
        await page.locator(`[name="terminalFontPreset"][value="${family}"]`).check();
        for (const width of [1440, 380, 1920]) {
            await page.setViewportSize({width, height: 900});
            await page.evaluate(theme => applyTheme(theme), width === 380 ? 'paper' : width === 1920 ? 'obsidian' : 'glass');
            await expect(modal).toBeVisible();
            await expect.poll(() => page.evaluate(selected => (
                document.fonts.check(`400 14px "${selected}"`, 'M')
                && document.fonts.check(`700 14px "${selected}"`, 'M')
                && document.fonts.check('14px "WebSSH Nerd Symbols"', '\uf07b')
            ), family)).toBe(true);
            await expect(page.locator('#terminalAppearancePreview .xterm-rows')).toHaveCSS('font-family', new RegExp(family));
            await expect(page.locator('#terminalAppearancePreview .xterm-rows')).toContainText('projects/');
            if (width !== 1440) await reviewScreenshot(page, {path: test.info().outputPath(`font-preview-${width}.png`)});
        }
        await modal.locator('[data-close-terminal-appearance]').first().click();
        await expect(modal).not.toBeVisible();
    }
    // Closing a preview must not save the draft or repeatedly fetch cached fonts.
    expect(await page.evaluate(() => TerminalAppearance.getPreferences().font_family)).toBeUndefined();
    expect(fonts.length).toBe(new Set(fonts).size);
    await assertNoExternalRequests(page);
});

test('an expired page asks for a reload instead of a generic save failure', async ({page}) => {
    await login(page);
    await page.route('**/api/account/preferences', route => route.fulfill({
        status: 400, json: {error: 'This page expired. Reload it and try again.', code: 'csrf_expired'},
    }));
    await page.locator('#terminalAppearanceBtn').click();
    await page.locator('#terminalAppearanceSave').click();
    await expect(page.locator('#terminalAppearanceStatus')).toHaveText(await page.evaluate(() => i18n.t('common.pageExpired')));
    await assertNoExternalRequests(page);
});

test('selection and reverse video stay readable in every theme', async ({page}) => {
    await login(page);
    const results = await page.evaluate(async () => {
        socket.emit = () => socket;
        SessionManager.createSession({session_id: 'colours', host: 'colours.example', username: 'ops', port: 22});
        SessionManager.assignSessionToPane('colours', 0);
        const terminal = TerminalManager.terminals.colours;
        const luminance = channels => channels.map(value => value / 255)
            .map(value => (value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4))
            .reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
        const contrast = (one, two) => {
            const [low, high] = [luminance(one), luminance(two)].sort((a, b) => a - b);
            return (high + 0.05) / (low + 0.05);
        };
        const channels = color => [color.rgba >>> 24, (color.rgba >>> 16) & 255, (color.rgba >>> 8) & 255];
        const cssChannels = value => value.match(/\d+/g).slice(0, 3).map(Number);
        await new Promise(resolve => setTimeout(resolve, 300));
        const measured = {};
        for (const theme of ['glass', 'solar', 'paper', 'noir', 'arctic-ice', 'rose-gold', 'cyberpunk-neon', 'emerald-matrix', 'obsidian', 'retro', 'werkbank']) {
            document.body.dataset.theme = theme;
            TerminalManager.applyThemeToTerminal('colours');
            await new Promise(resolve => terminal.write('\x1bc\x1b[7mreverse\x1b[0m', resolve));
            await new Promise(resolve => setTimeout(resolve, 60));
            const colors = terminal._core._themeService.colors;
            const reverse = getComputedStyle([...terminal.element.querySelectorAll('.xterm-rows span')].find(span => span.textContent === 'reverse'));
            measured[theme] = {
                selection: contrast(channels(colors.selectionBackgroundOpaque), channels(colors.background)),
                selectedText: contrast(channels(colors.selectionBackgroundOpaque), channels(colors.foreground)),
                reverse: contrast(cssChannels(reverse.color), cssChannels(reverse.backgroundColor)),
                brightBlack: contrast(channels(colors.ansi[8]), channels(colors.background)),
            };
        }
        return measured;
    });
    for (const [theme, value] of Object.entries(results)) {
        expect(value.selection, `${theme} selection`).toBeGreaterThan(1.35);
        expect(value.selectedText, `${theme} selected text`).toBeGreaterThan(4.5);
        expect(value.reverse, `${theme} reverse video`).toBeGreaterThan(7);
        expect(value.brightBlack, `${theme} bright black`).toBeGreaterThan(3.5);
    }
    expect(results.werkbank.selection).toBeGreaterThan(2.2);
});

test('screen reader support is off until switched on and then exposes terminal output', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        SessionManager.createSession({session_id: 'reader', host: 'reader.example', username: 'ops', port: 22});
        SessionManager.assignSessionToPane('reader', 0);
        return new Promise(resolve => setTimeout(() => TerminalManager.terminals.reader.write('first-output\r\n', resolve), 400));
    });
    const tree = page.locator('#terminalGrid .xterm-accessibility');
    await expect(tree).toHaveCount(0);
    const option = page.getByRole('checkbox', {name: 'Screen reader support'});
    const save = async checked => {
        await page.locator('#terminalAppearanceBtn').click();
        await option.setChecked(checked);
        await page.locator('#terminalAppearanceSave').click();
        await expect(page.locator('#terminalAppearanceStatus')).toHaveText('Saved. Applied to all sessions.');
        await page.locator('#terminalAppearanceModal [data-close-terminal-appearance]').first().click();
    };
    await save(true);
    await expect(tree).toContainText('first-output');
    await page.locator('#terminalAppearanceBtn').click();
    await expect(option).toBeChecked();
    await page.keyboard.press('Escape');
    await save(false);
    await expect(tree).toHaveCount(0);
    await save(true);
    await page.reload();
    await page.waitForFunction(() => typeof TerminalManager !== 'undefined');
    expect(await page.evaluate(() => TerminalManager.isScreenReaderMode())).toBe(true);
});
