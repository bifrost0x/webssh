const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, reviewScreenshot, THEMES} = require('./helpers');

const color = (page, name) => page.locator(`#themeEditor [data-color="${name}"]`);
const cssVar = (page, name) => page.evaluate(variable => getComputedStyle(document.body).getPropertyValue(variable).trim(), name);

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test('a custom theme is created, followed by open tabs, edited and deleted', async ({page, context}) => {
    await login(page);
    const settings = await context.newPage();
    await settings.goto('/settings#preferences');
    const select = settings.locator('#settingsThemeSelect');
    await select.selectOption('noir');
    await expect(select).toBeEnabled();
    await expect(settings.locator('#themeEdit')).toBeHidden();

    // Cancel leaves nothing behind.
    await settings.locator('#themeCopy').click();
    await expect(settings.locator('#themeEditorName')).toHaveValue('Noir Terminal (copy)');
    await color(settings, 'accent').fill('#ff8800');
    expect(await cssVar(settings, '--ws2-accent')).toBe('#ff8800');
    await settings.locator('#themeEditorCancel').click();
    await expect(settings.locator('body')).not.toHaveAttribute('data-custom-theme');
    await expect(select).toHaveValue('noir');

    await settings.locator('#themeCopy').click();
    await settings.locator('#themeEditorName').fill('Orange <b>');
    await color(settings, 'accent').fill('#ff8800');
    await color(settings, 'term_background').fill('#001122');
    // Text that cannot be read is refused, a light surface as well.
    await color(settings, 'text').fill('#222222');
    await expect(settings.locator('#themeEditorIssue')).toContainText('Too little contrast to the background: Text');
    await expect(settings.locator('#themeEditorSave')).toBeDisabled();
    await color(settings, 'text').fill('#ffffff');
    await color(settings, 'surface').fill('#eeeeee');
    await expect(settings.locator('#themeEditorIssue')).toContainText('Paper Ops');
    await color(settings, 'surface').fill('#101010');
    await expect(settings.locator('#themeEditorIssue')).toBeHidden();
    await settings.locator('#themeEditorSave').click();
    await expect(settings.locator('#themeEditor')).toBeHidden();
    await expect(select.locator('option:checked')).toHaveText('Orange <b>');

    // The open workspace follows, terminal colours included, and keeps it.
    await expect(page.locator('body')).toHaveAttribute('data-custom-theme');
    const terminal = () => page.evaluate(() => TerminalManager.buildTheme().background);
    expect(await terminal()).toBe('#001122');
    await page.reload();
    expect(await terminal()).toBe('#001122');
    expect(await cssVar(page, '--ws2-accent')).toBe('#ff8800');
    await expect(page.locator('.account-dropdown-header').first()).toHaveCSS('background-image', 'none');

    await settings.reload();
    await settings.locator('#themeEdit').click();
    await expect(color(settings, 'accent')).toHaveValue('#ff8800');
    await color(settings, 'accent').fill('#00ccaa');
    await settings.locator('#themeEditorSave').click();
    await expect(settings.locator('#themeEditor')).toBeHidden();
    await expect.poll(() => cssVar(page, '--ws2-accent')).toBe('#00ccaa');

    // The built-in theme it came from is a different choice.
    await select.selectOption('noir');
    await expect(select).toBeEnabled();
    await expect(page.locator('body')).not.toHaveAttribute('data-custom-theme');
    await settings.reload();
    await expect(select).toHaveValue('noir');
    await select.selectOption({label: 'Orange <b>'});
    await expect(select).toBeEnabled();
    await settings.reload();
    await expect(select.locator('option:checked')).toHaveText('Orange <b>');

    await settings.locator('#themeDelete').click();
    await settings.locator('dialog .btn-danger').click();
    await expect(select).toHaveValue('noir');
    await expect(select.locator('option', {hasText: 'Orange'})).toHaveCount(0);
    await expect(page.locator('body')).not.toHaveAttribute('data-custom-theme');
    await select.selectOption('glass');
    await expect(select).toBeEnabled();
    await settings.close();
});

test('a slow, failed or foreign answer keeps the draft and the theme list usable', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings#preferences');
    const select = page.locator('#settingsThemeSelect');
    const status = page.locator('#settingsPreferenceStatus');
    let answer;
    let sent = 0;
    await page.route('**/api/account/themes/*', async route => {
        sent++;
        await new Promise(resolve => { answer = async reply => { await (reply ? route.fulfill(reply) : route.continue()); resolve(); }; });
    });
    await page.locator('#themeCopy').click();
    await page.locator('#themeEditorName').fill('\u{1f469}\u200d\u{1f4bb} d\u00adev');
    for (const reply of [{status: 503, json: {}}, {status: 200, contentType: 'text/html', body: '<p>Sign in</p>'}]) {
        answer = null;
        await page.locator('#themeEditorSave').click();
        await expect.poll(() => Boolean(answer)).toBe(true);
        for (const control of ['#themeEditorCancel', '#themeEditorSave', '#themeEditorName', '#themeEditor [data-color="accent"]']) {
            await expect(page.locator(control)).toBeDisabled();
        }
        await answer(reply);
        await expect(status).toHaveText(`Request failed (HTTP ${reply.status}).`);
        await expect(page.locator('#themeEditorSave')).toBeFocused();
        await expect(select).toBeDisabled();
    }
    answer = null;
    await page.locator('#themeEditorSave').click();
    await expect.poll(() => Boolean(answer)).toBe(true);
    await answer();
    await expect(select.locator('option:checked')).toHaveText('\u{1f469}\u200d\u{1f4bb} dev');
    expect(sent).toBe(3);
    await page.unroute('**/api/account/themes/*');

    // The theme buttons wait for a theme change.
    await page.route('**/api/account/preferences', async route => {
        await expect(page.locator('#themeCopy')).toBeDisabled();
        await route.fulfill({status: 503, json: {}});
    });
    await select.selectOption('paper');
    await expect(select).toBeEnabled();
    await expect(select.locator('option:checked')).toHaveText('\u{1f469}\u200d\u{1f4bb} dev');
    await page.unroute('**/api/account/preferences');

    await page.locator('#themeDelete').click();
    await page.locator('dialog .btn-danger').click();
    await expect(page.locator('#themeDelete')).toBeHidden();
    await expect(select).toBeEnabled();
});

test('the theme limit is named before a new theme is started', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    const colors = Object.fromEntries(await page.evaluate(() => ThemePreference.COLORS.map(name => [name, '#102030'])));
    await page.route('**/settings', async route => {
        const response = await route.fetch();
        const themes = Array.from({length: 20}, (_, index) => ({id: `theme${1000 + index}`, name: `T${index}`, base: 'noir', colors}));
        await route.fulfill({response, body: (await response.text())
            .replace('data-custom-themes="[]"', () => `data-custom-themes="${JSON.stringify(themes).replaceAll('"', '&#34;')}"`)});
    });
    await page.goto('/settings#preferences');
    await page.locator('#themeCopy').click();
    await expect(page.locator('#settingsPreferenceStatus')).toHaveText('You can keep 20 themes. Delete one first.');
    await expect(page.locator('#themeEditor')).toBeHidden();
});

test('borders, terminal and the ready state follow the same rules in every built-in theme', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings#preferences');
    const select = page.locator('#settingsThemeSelect');
    for (const theme of await select.locator('optgroup:not([id]) option').evaluateAll(options => options.map(option => option.value))) {
        const value = await page.evaluate(id => {
            ThemePreference.show(document.body, id, null);
            const context = Object.assign(document.createElement('canvas'), {width: 1, height: 1}).getContext('2d');
            const probe = document.body.appendChild(document.createElement('span'));
            probe.style.transition = 'none';
            const color = name => {
                [...new Set(['--ws2-surface', name])].forEach(variable => {
                    probe.style.color = `var(${variable})`;
                    context.fillStyle = getComputedStyle(probe).color;
                    context.fillRect(0, 0, 1, 1);
                });
                return `#${[...context.getImageData(0, 0, 1, 1).data].slice(0, 3).map(part => part.toString(16).padStart(2, '0')).join('')}`;
            };
            const surface = color('--ws2-surface');
            const result = {
                border: ThemePreference.contrast(color('--ws2-border'), surface),
                strong: ThemePreference.contrast(color('--ws2-border-strong'), surface),
                ready: ThemePreference.contrast(color('--ui-ready'), surface),
                terminal: ThemePreference.contrast(color('--term-background'), surface),
            };
            probe.remove();
            return result;
        }, theme);
        expect(value.border, `${theme} border`).toBeGreaterThan(1.45);
        expect(value.strong, `${theme} strong border`).toBeGreaterThan(2.95);
        expect(value.ready, `${theme} ready`).toBeGreaterThan(4.5);
        // Letterpress sets a dark terminal on light paper on purpose.
        if (theme === 'letterpress') expect(value.terminal, `${theme} terminal next to the surface`).toBeGreaterThan(12);
        else expect(value.terminal, `${theme} terminal next to the surface`).toBeLessThan(1.25);
    }
});

// Reduced motion gives every element a short transition: the copy must still
// read the colours of the theme, not the previous colour of its probe.
test('a copy takes the colours of the theme with reduced motion', async ({page}) => {
    await page.emulateMedia({reducedMotion: 'reduce'});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings#preferences');
    await page.locator('#settingsThemeSelect').selectOption('glass');
    await expect(page.locator('#settingsThemeSelect')).toBeEnabled();
    const surface = await cssVar(page, '--ws2-surface');
    const text = await cssVar(page, '--ws2-text');
    await page.locator('#themeCopy').click();
    await expect(color(page, 'surface')).toHaveValue(surface);
    await expect(color(page, 'text')).toHaveValue(text);
    await expect(page.locator('#themeEditorIssue')).toBeHidden();
    await expect(page.locator('#themeEditorSave')).toBeEnabled();
    await page.locator('#themeEditorCancel').click();
    await expect(page.locator('body')).not.toHaveAttribute('data-custom-theme');
});

test('a copy of every built-in theme can be saved as it is and fits a phone', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.setViewportSize({width: 360, height: 780});
    await page.goto('/settings#preferences');
    const values = await page.locator('#settingsThemeSelect optgroup:not([id]) option').evaluateAll(options => options.map(option => option.value));
    expect([...values].sort()).toEqual([...THEMES].sort());
    for (const theme of values) {
        await page.locator('#settingsThemeSelect').selectOption(theme);
        await expect(page.locator('#settingsThemeSelect')).toBeEnabled();
        await page.locator('#themeCopy').click();
        await expect(page.locator('#themeEditorSave'), theme).toBeEnabled();
        await expect(page.locator('#themeEditorHint'), theme).toHaveText('');
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), theme).toBe(true);
        await reviewScreenshot(page, {path: test.info().outputPath(`${theme}.png`)});
        await page.locator('#themeEditorCancel').click();
    }
    await page.locator('#settingsThemeSelect').selectOption('glass');
    await expect(page.locator('#settingsThemeSelect')).toBeEnabled();
});
