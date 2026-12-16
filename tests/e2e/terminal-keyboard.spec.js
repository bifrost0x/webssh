const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

async function openTerminals(page, count = 1) {
    await login(page);
    await page.evaluate(total => {
        window.__emitted = [];
        socket.emit = (event, payload) => { window.__emitted.push({event, payload}); return socket; };
        for (let index = 1; index <= total; index++) {
            SessionManager.createSession({session_id: `term-${index}`, host: `host-${index}.example`, username: 'ops', port: 22});
        }
        SessionManager.assignSessionToPane('term-1', 0);
        SessionManager.switchSession('term-1');
    }, count);
    await expect(page.locator('.terminal-pane.active .xterm-helper-textarea')).toBeFocused();
}

const sentInput = page => page.evaluate(() => window.__emitted
    .filter(item => item.event === 'ssh_input').map(item => item.payload.data));

test('the shell keeps its keys and three chords leave the terminal', async ({page}) => {
    await openTerminals(page);
    const terminal = page.locator('.terminal-pane.active .xterm-helper-textarea');
    await expect(terminal).toHaveAccessibleDescription(/Ctrl\+Shift\+F6/);
    for (const [key, data] of [['Control+k', '\x0b'], ['Control+f', '\x06'], ['F1', '\x1bOP'],
        ['F6', '\x1b[17~'], ['Shift+F6', '\x1b[17;2~'], ['Control+F6', '\x1b[17;5~'], ['Tab', '\t'], ['Shift+Tab', '\x1b[Z'], ['Escape', '\x1b'], ['Shift+F', 'F']]) {
        await page.evaluate(() => { window.__emitted = []; });
        await page.keyboard.press(key);
        expect((await sentInput(page)).join(''), key).toBe(data);
        await expect(terminal, key).toBeFocused();
    }

    await page.evaluate(() => { window.__emitted = []; });
    await page.keyboard.press('Control+Shift+F');
    await expect(page.locator('#terminalSearchInput')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(terminal).toBeFocused();
    await page.keyboard.press('Control+Shift+F6');
    await expect(page.locator('#tab-term-1')).toBeFocused();
    await page.locator('.terminal-pane.active .xterm-helper-textarea').focus();
    await page.keyboard.press('Control+Shift+K');
    await expect(page.locator('#commandPaletteInput')).toBeFocused();
    await page.keyboard.press('Escape');
    await page.locator('#tab-term-1').focus();
    expect(await sentInput(page)).toEqual([]);
    await page.keyboard.press('Control+k');
    await expect(page.locator('#commandPaletteInput')).toBeFocused();
    await page.keyboard.type('search in');
    await page.keyboard.press('Enter');
    await expect(page.locator('#terminalSearchInput')).toBeFocused();
    await page.locator('#terminalSearchBtn').click();
    await expect(page.locator('#terminalSearchBar')).toBeHidden();
});

test('terminal search opens from the session menu of a phone and stays inside the screen', async ({page}) => {
    await page.setViewportSize({width: 320, height: 700});
    await openTerminals(page);
    await page.locator('#compactSessionMenuBtn').click();
    await page.locator('#mobileSearchAction').click();
    await expect(page.locator('#terminalSearchInput')).toBeFocused();
    const box = await page.locator('#terminalSearchBar').boundingBox();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(320);
    expect((await page.locator('#terminalSearchInput').boundingBox()).width).toBeGreaterThan(100);
});

test('Ctrl+F outside the session workspace leaves the terminal search closed', async ({page}) => {
    await openTerminals(page);
    await page.locator('#tab-term-1').focus();
    await page.keyboard.press('Control+f');
    await expect(page.locator('#terminalSearchBar')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('#terminalSearchBar')).toBeHidden();

    await page.evaluate(() => window.primaryWorkspaceController.open('overview', document.getElementById('connectionOverview')));
    await expect(page.locator('body')).toHaveAttribute('data-primary-workspace', 'overview');
    await page.evaluate(() => {
        window.__searchKey = null;
        window.addEventListener('keydown', event => {
            if (event.key.toLowerCase() === 'f') window.__searchKey = event.defaultPrevented;
        });
        document.activeElement?.blur();
    });
    await page.keyboard.press('Control+f');
    // The browser keeps its own search, and no hidden terminal search opens.
    await expect.poll(() => page.evaluate(() => window.__searchKey)).toBe(false);
    await page.evaluate(() => window.primaryWorkspaceController.showWorkspaces());
    await expect(page.locator('#terminalSearchBar')).toBeHidden();
});
