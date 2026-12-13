const {test, expect} = require('playwright/test');
const {assertNoExternalRequests, login, openWorkspace, waitForInventory} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test('selecting terminal text copies it only after the setting is turned on', async ({page}) => {
    const openTerminal = async () => {
        await page.evaluate(() => {
            window.__copied = [];
            window.TerminalManager.writeTextToClipboard = async text => { window.__copied.push(text); };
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
    const copied = () => page.evaluate(() => window.__copied);

    await login(page);
    await openTerminal();
    await selectWord();
    expect(await copied()).toEqual([]);

    await page.goto('/settings#preferences');
    const input = page.locator('#copyOnSelectInput');
    await expect(input).not.toBeChecked();
    await input.check();
    await expect(page.locator('#settingsPreferenceStatus')).toHaveText('Setting saved.');
    await page.reload();
    await expect(input).toBeChecked();
    await expect(input.locator('..').locator('span')).toHaveText('Enabled');

    await page.goto('/');
    await waitForInventory(page);
    await openWorkspace(page);
    await openTerminal();
    await selectWord();
    expect((await copied()).at(-1)).toContain('first');

    // A drag counts when the button is released outside the terminal.
    const screen = await page.locator('#terminal-copy .xterm-screen').boundingBox();
    await page.mouse.move(screen.x + 2, screen.y + 8);
    await page.mouse.down();
    await page.mouse.move(screen.x + 300, screen.y + 8, {steps: 4});
    await page.mouse.move(screen.x + 300, 4, {steps: 4});
    await page.evaluate(() => { window.__copied = []; });
    await page.mouse.move(screen.x + screen.width, screen.y + 8);
    await page.mouse.up();
    expect(await copied()).toEqual(['first-word second']);

    // A plain click selects nothing and leaves the clipboard alone.
    await page.mouse.click(screen.x + 200, screen.y + 100);
    expect(await copied()).toHaveLength(1);
});
