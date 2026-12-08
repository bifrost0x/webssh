const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, reviewScreenshot} = require('./helpers');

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

test('a copy of every built-in theme can be saved as it is and fits a phone', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.setViewportSize({width: 360, height: 780});
    await page.goto('/settings#preferences');
    const values = await page.locator('#settingsThemeSelect optgroup:not([id]) option').evaluateAll(options => options.map(option => option.value));
    expect(values).toHaveLength(11);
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
