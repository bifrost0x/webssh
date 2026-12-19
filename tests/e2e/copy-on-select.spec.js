const {test, expect} = require('playwright/test');
const {assertNoExternalRequests, login, openWorkspace, waitForInventory} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

// The real clipboard without granted permissions: a granted permission would
// lift the browser's limit on writes long after a click. Chromium's headless
// shell refuses all Clipboard API writes and copies through the textarea
// fallback, so a drag held past that limit is covered by the unit tests.
test('selecting terminal text copies it until the setting is turned off', async ({page}) => {
    const openTerminal = async () => {
        await page.evaluate(() => {
            SessionManager.createSession({session_id: 'copy', host: 'copy.example', port: 22, username: 'ops'});
            SessionManager.assignSessionToPane('copy', 0);
            SessionManager.switchSession('copy');
        });
        await page.waitForFunction(() => window.TerminalManager.terminalReady.copy === true);
        await page.evaluate(() => new Promise(resolve => window.TerminalManager.terminals.copy.write('first-word second', resolve)));
    };
    const selectWord = async () => {
        const screen = await page.locator('#terminal-copy .xterm-screen').boundingBox();
        await page.mouse.dblclick(screen.x + 12, screen.y + 8);
        await expect.poll(() => page.evaluate(() => window.TerminalManager.terminals.copy.getSelection())).toContain('first');
    };
    // Reads the clipboard the way a user pastes, which needs no permission.
    // A fixed field keeps the terminal from resizing, which clears a selection.
    const clipboard = async () => {
        await page.evaluate(() => {
            const probe = Object.assign(document.createElement('textarea'), {id: 'clipboardProbe'});
            probe.style.cssText = 'position: fixed; top: 0; left: 0; width: 4px; height: 4px; opacity: 0';
            document.body.append(probe);
        });
        const probe = page.locator('#clipboardProbe');
        await probe.focus();
        await page.keyboard.press('ControlOrMeta+V');
        const text = await probe.inputValue();
        await probe.evaluate(element => element.remove());
        return text;
    };
    const denied = page.locator('#notificationContainer .notification').filter({hasText: 'Clipboard access denied'});

    await login(page);
    await openTerminal();
    await selectWord();
    expect(await clipboard()).toContain('first');

    // A drag counts when the button is released outside the terminal.
    const screen = await page.locator('#terminal-copy .xterm-screen').boundingBox();
    await page.mouse.move(screen.x + 2, screen.y + 8);
    await page.mouse.down();
    await page.mouse.move(screen.x + 300, screen.y + 8, {steps: 4});
    await page.mouse.move(screen.x + 300, 4, {steps: 4});
    await page.mouse.move(screen.x + screen.width, screen.y + 8);
    await page.mouse.up();
    await expect.poll(clipboard).toBe('first-word second');
    await expect(denied).toHaveCount(0);

    // A plain click selects nothing and leaves the clipboard alone.
    await page.mouse.click(screen.x + 200, screen.y + 100);
    expect(await clipboard()).toBe('first-word second');

    // So does a drag over the blank cells right of the text.
    await page.mouse.move(screen.x + 300, screen.y + 8);
    await page.mouse.down();
    await page.mouse.move(screen.x + 500, screen.y + 8, {steps: 5});
    await page.mouse.up();
    expect(await page.evaluate(() => window.TerminalManager.terminals.copy.hasSelection())).toBe(true);
    expect(await clipboard()).toBe('first-word second');

    await page.goto('/settings#preferences');
    const input = page.locator('#copyOnSelectInput');
    await expect(input).toBeChecked();
    await input.uncheck();
    await expect(page.locator('#settingsPreferenceStatus')).toHaveText('Setting saved.');
    await page.reload();
    await expect(input).not.toBeChecked();
    await expect(input.locator('..').locator('span')).toHaveText('Disabled');

    await page.goto('/');
    await waitForInventory(page);
    await openWorkspace(page);
    await openTerminal();
    await selectWord();
    expect(await clipboard()).toBe('first-word second');
});
