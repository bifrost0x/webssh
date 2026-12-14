const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

async function openSession(page) {
    await login(page);
    await page.evaluate(() => {
        window.__input = [];
        socket.emit = (event, payload) => {
            if (event === 'ssh_input') window.__input.push(payload.data);
            return socket;
        };
        SessionManager.createSession({session_id: 'phone', host: 'phone.example', username: 'ops', port: 22});
        SessionManager.assignSessionToPane('phone', 0);
        SessionManager.switchSession('phone');
    });
}

const takeInput = page => page.evaluate(() => window.__input.splice(0).join(''));
const activeRows = page => page.evaluate(() => SessionManager.getActiveTerminal().rows);

// A terminal opened before its fonts arrive is refitted once they load. Read
// sizes only after the row count holds still across two frames.
async function settledRows(page) {
    await page.evaluate(() => document.fonts.ready);
    let previous;
    await expect.poll(async () => {
        const rows = await page.evaluate(() => new Promise(resolve => requestAnimationFrame(
            () => requestAnimationFrame(() => resolve(SessionManager.getActiveTerminal().rows)),
        )));
        const stable = rows === previous;
        previous = rows;
        return stable;
    }).toBe(true);
    return previous;
}
const key = (page, name) => page.locator(`[data-terminal-key="${name}"]`);

test.describe('touch phone', () => {
    test.use({viewport: {width: 390, height: 780}, hasTouch: true, isMobile: true, permissions: ['clipboard-read', 'clipboard-write']});

    test('the key row sends the keys a phone keyboard lacks', async ({page}) => {
        await openSession(page);
        await page.locator('#mobileCommandToggle').tap();
        await expect(page.locator('#mobileKeyRow')).toBeVisible();
        await expect(page.locator('#mobileInput')).toBeFocused();
        for (const [name, data] of [['esc', '\x1b'], ['tab', '\t'], ['up', '\x1b[A'], ['left', '\x1b[D']]) {
            await key(page, name).tap();
            expect(await takeInput(page), name).toBe(data);
            await expect(page.locator('#mobileInput')).toBeFocused();
        }
        await page.evaluate(() => new Promise(resolve => SessionManager.getActiveTerminal().write('\x1b[?1h', resolve)));
        await key(page, 'up').tap();
        expect(await takeInput(page)).toBe('\x1bOA');

        // Ctrl waits for one character and leaves the draft alone.
        await page.locator('#mobileInput').fill('draft');
        await key(page, 'ctrl').tap();
        await expect(key(page, 'ctrl')).toHaveAttribute('aria-pressed', 'true');
        await page.keyboard.type('c');
        expect(await takeInput(page)).toBe('\x03');
        await expect(page.locator('#mobileInput')).toHaveValue('draft');
        await expect(key(page, 'ctrl')).toHaveAttribute('aria-pressed', 'false');
        await page.keyboard.type('s');
        await expect(page.locator('#mobileInput')).toHaveValue('drafts');

        // Tab completes the typed text, so it goes first and without Enter.
        await key(page, 'tab').tap();
        await expect(page.locator('#mobileInput')).toHaveValue('');
        expect(await takeInput(page)).toBe('drafts\t');

        await page.evaluate(() => new Promise(resolve => SessionManager.getActiveTerminal().write('copied-word', resolve)));
        await page.evaluate(() => SessionManager.getActiveTerminal().selectAll());
        await key(page, 'copy').tap();
        await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toContain('copied-word');
    });

    test('Send with an empty input presses Enter', async ({page}) => {
        await openSession(page);
        await page.locator('#mobileCommandToggle').tap();
        await key(page, 'up').tap();
        expect(await takeInput(page)).toBe('\x1b[A');
        await page.locator('#mobileSendBtn').tap();
        await expect.poll(() => takeInput(page)).toBe('\r');
        await page.locator('#mobileInput').fill('ls');
        await page.locator('#mobileSendBtn').tap();
        await expect.poll(() => takeInput(page)).toBe('ls\r');
    });

    test('a key never overtakes a word the keyboard is still composing', async ({page}) => {
        await openSession(page);
        await page.locator('#mobileCommandToggle').tap();
        // The command input takes the focus one frame later; without this wait it could take the word.
        await expect(page.locator('#mobileInput')).toBeFocused();
        const terminal = page.locator('.terminal-pane.active .xterm-helper-textarea');
        await terminal.focus();
        const cdp = await page.context().newCDPSession(page);
        await cdp.send('Input.imeSetComposition', {text: 'hello', selectionStart: 5, selectionEnd: 5});
        await key(page, 'esc').tap();
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 50)));
        expect(await takeInput(page)).toBe('hello\x1b');
        await expect(terminal).toBeFocused();
        await key(page, 'ctrl').tap();
        await page.keyboard.type('d');
        expect(await takeInput(page)).toBe('\x04');
        await expect(terminal).toBeFocused();
    });

    test('the open command bar leaves the last terminal rows visible', async ({page}) => {
        await openSession(page);
        const rows = () => activeRows(page);
        const before = await settledRows(page);
        await page.locator('#mobileCommandToggle').tap();
        await expect.poll(rows).toBeLessThan(before);
        const screen = await page.locator('.terminal-pane.active .xterm-screen').boundingBox();
        const bar = await page.locator('#sessionBar').boundingBox();
        const status = await page.locator('#workspaceStatusBar').boundingBox();
        expect(screen.y + screen.height).toBeLessThanOrEqual(bar.y);
        if (status) expect(bar.y + bar.height).toBeLessThanOrEqual(status.y);
        await page.locator('#mobileInputCloseBtn').tap();
        await expect.poll(rows).toBe(before);
    });
});

test('a narrow desktop window gets no key row', async ({page}) => {
    await page.setViewportSize({width: 600, height: 800});
    await openSession(page);
    await page.locator('#mobileCommandToggle').click();
    await expect(page.locator('#mobileInputBar')).toBeVisible();
    await expect(page.locator('#mobileKeyRow')).toBeHidden();
});
