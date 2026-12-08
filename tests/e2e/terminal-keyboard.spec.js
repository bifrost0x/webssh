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

test('the shell keeps its keys and two chords leave the terminal', async ({page}) => {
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
    expect(await sentInput(page)).toEqual([]);
    await page.keyboard.press('Control+k');
    await expect(page.locator('#commandPaletteInput')).toBeFocused();
    await page.keyboard.type('search in');
    await page.keyboard.press('Enter');
    await expect(page.locator('#terminalSearchInput')).toBeFocused();
    await page.locator('#terminalSearchBtn').click();
    await expect(page.locator('#terminalSearchBar')).toBeHidden();
});

test('terminal search opens from the phone menu and stays inside the screen', async ({page}) => {
    await page.setViewportSize({width: 320, height: 700});
    await openTerminals(page);
    await page.locator('#mobileMoreBtn').click();
    await page.locator('#mobileSearchAction').click();
    await expect(page.locator('#terminalSearchInput')).toBeFocused();
    const box = await page.locator('#terminalSearchBar').boundingBox();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(320);
    expect((await page.locator('#terminalSearchInput').boundingBox()).width).toBeGreaterThan(100);
});
