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

    test('the characters of the key row go into the command being written', async ({page}) => {
        await openSession(page);
        await page.locator('#mobileCommandToggle').tap();
        const input = page.locator('#mobileInput');
        await expect(input).toBeFocused();
        await page.keyboard.type('cat ');
        await key(page, '/').tap();
        await page.keyboard.type('etc/hosts');
        await expect(input).toHaveValue('cat /etc/hosts');
        // They replace the selection and leave the cursor behind them.
        await input.evaluate(element => element.setSelectionRange(0, 3));
        await key(page, '~').tap();
        await key(page, '-').tap();
        await expect(input).toHaveValue('~- /etc/hosts');
        expect(await takeInput(page)).toBe('');
        await page.locator('#mobileSendBtn').tap();
        await expect.poll(() => takeInput(page)).toBe('~- /etc/hosts\r');
        // Ctrl still makes a control character of it, and a focused terminal gets the key itself.
        await input.fill('draft');
        await key(page, 'ctrl').tap();
        await key(page, '/').tap();
        expect(await takeInput(page)).toBe('\x1f');
        await expect(input).toHaveValue('draft');
        await page.locator('.terminal-pane.active .xterm-helper-textarea').focus();
        await key(page, '|').tap();
        expect(await takeInput(page)).toBe('|');
        await expect(input).toHaveValue('draft');
    });

    for (const width of [320, 360, 390]) {
        test(`every key is in sight at ${width}px`, async ({page}) => {
            await page.setViewportSize({width, height: 740});
            await openSession(page);
            await expect(key(page, 'paste')).toBeVisible();
            const boxes = await page.locator('#mobileKeyRow button').evaluateAll(buttons => buttons.map(button => button.getBoundingClientRect().toJSON()));
            expect(boxes).toHaveLength(14);
            // The rows stand close together and leave the height to the terminal.
            const rows = new Set(boxes.map(box => box.top)).size;
            expect((await page.locator('#mobileKeyRow').boundingBox()).height).toBeLessThanOrEqual(rows * 50);
            for (const box of boxes) {
                expect(box.left).toBeGreaterThanOrEqual(0);
                expect(box.right).toBeLessThanOrEqual(width);
                expect(box.bottom).toBeLessThanOrEqual(740);
                expect(Math.min(box.width, box.height)).toBeGreaterThanOrEqual(44);
            }
        });
    }

    test('a held arrow key repeats until it is released', async ({page}) => {
        await openSession(page);
        const cdp = await page.context().newCDPSession(page);
        const {x, y, width, height} = await key(page, 'left').boundingBox();
        const touchPoints = [{x: x + width / 2, y: y + height / 2}];
        await cdp.send('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints});
        await expect.poll(() => page.evaluate(() => window.__input.length)).toBeGreaterThan(3);
        await cdp.send('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
        const sent = await takeInput(page);
        expect(sent.replaceAll('\x1b[D', '')).toBe('');
        await page.waitForTimeout(300);
        expect(await takeInput(page)).toBe('');
        // A short tap afterwards is one press again.
        await key(page, 'left').tap();
        expect(await takeInput(page)).toBe('\x1b[D');
        // The key stops with its terminal.
        await cdp.send('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints});
        await expect.poll(() => page.evaluate(() => window.__input.length)).toBeGreaterThan(1);
        await page.evaluate(() => { SessionManager.getActiveTerminal = () => null; });
        await page.waitForTimeout(150);
        await takeInput(page);
        await page.waitForTimeout(300);
        expect(await takeInput(page)).toBe('');
        await cdp.send('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
    });

    test('the settings choose the keys', async ({page}) => {
        await openSession(page);
        const shown = () => page.locator('#mobileKeyRow [data-terminal-key]').evaluateAll(buttons => buttons.map(button => button.dataset.terminalKey).join());
        const usual = await shown();
        const settings = await page.context().newPage();
        await settings.goto('/settings#preferences');
        const choice = settings.locator('#terminalKeyChoice');
        await expect(choice.getByRole('checkbox', {name: 'Arrow up'})).toBeChecked();
        await expect(choice.getByRole('checkbox', {name: 'F10', exact: true})).not.toBeChecked();
        expect(await settings.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        await choice.getByRole('checkbox', {name: 'F10', exact: true}).tap();
        await choice.getByRole('checkbox', {name: 'Copy Selection'}).tap();
        await expect(settings.locator('#settingsPreferenceStatus')).toHaveText('Setting saved.');
        // The open workspace follows, and so does the next visit of the settings.
        await expect.poll(shown).toBe(usual.replace(',copy,', ',f10,'));
        await key(page, 'f10').tap();
        expect(await takeInput(page)).toBe('\x1b[21~');
        await settings.reload();
        await expect(choice.getByRole('checkbox', {name: 'F10', exact: true})).toBeChecked();
        const checked = choice.getByRole('checkbox', {checked: true});
        for (let left = await checked.count(); left > 0; left -= 1) await checked.first().tap();
        await expect.poll(shown).toBe('');
        await settings.locator('#terminalKeysReset').tap();
        await expect.poll(shown).toBe(usual);
        await settings.close();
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
        expect(screen.y + screen.height).toBeLessThanOrEqual(bar.y);
        expect(bar.y + bar.height).toBeLessThanOrEqual(780);
        await page.locator('#mobileInputCloseBtn').tap();
        await expect.poll(rows).toBe(before);
    });
});

for (const width of [500, 900, 1280, 1920]) {
    test(`a computer gets no terminal keys at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 800});
        await openSession(page);
        await expect(page.locator('.terminal-pane.active .xterm-screen')).toBeVisible();
        await expect(page.locator('#mobileKeyRow [data-terminal-key]:visible')).toHaveCount(0);
    });
}

test.describe('tablet', () => {
    test.use({viewport: {width: 820, height: 1180}, hasTouch: true, isMobile: true});
    test('a tablet shows every key beside its list of sessions', async ({page}) => {
        await openSession(page);
        const tops = await page.locator('#mobileKeyRow button:visible').evaluateAll(buttons => buttons
            .map(button => button.getBoundingClientRect()).filter(box => box.left >= 0 && box.right <= innerWidth && box.bottom <= innerHeight).map(box => box.top));
        expect(tops).toHaveLength(14);
        expect(new Set(tops).size).toBeLessThanOrEqual(2);
    });
});

test('a narrow desktop window gets no keys its keyboard has', async ({page}) => {
    await page.setViewportSize({width: 600, height: 800});
    await openSession(page);
    await page.locator('#mobileCommandToggle').click();
    await expect(page.locator('#mobileInputBar')).toBeVisible();
    await expect(page.locator('#mobileKeyRow [data-terminal-key]:visible')).toHaveCount(0);
});
