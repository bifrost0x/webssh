const {test, expect} = require('playwright/test');
const {login, openWorkspace, reviewScreenshot, waitForInventory} = require('./helpers');

async function setup(page, signIn = true) {
    if (signIn) await login(page);
    await page.evaluate(() => {
        const emit = window.socket.emit.bind(window.socket);
        window.__terminalInputs = [];
        window.socket.emit = (event, payload, ...rest) => {
            if (payload?.session_id?.startsWith('safe-')) {
                if (event === 'ssh_input') window.__terminalInputs.push(payload);
                rest.find(value => typeof value === 'function')?.({success: true});
                return window.socket;
            }
            return emit(event, payload, ...rest);
        };
    });
    await connect(page, 'safe-one', 'alpha.example');
}
async function connect(page, id, host) {
    await page.evaluate(({id, host}) => {
        window.socket.listeners('ssh_connected').forEach(listener => listener({session_id: id, host,
            port: 22, username: 'ops', client_request_id: `reconnect_${id}`}));
    }, {id, host});
    // Phones keep the tabs in the list of open sessions.
    await expect(page.locator(`#tab-${id}`)).toBeAttached();
}
async function nativePaste(page, text, selector = '#terminal-safe-one .xterm-helper-textarea') {
    await page.locator(selector).evaluate((element, text) => {
        const clipboardData = new DataTransfer();
        clipboardData.setData('text/plain', text);
        element.dispatchEvent(new ClipboardEvent('paste', {bubbles: true, cancelable: true, clipboardData}));
    }, text);
}
async function inputs(page) { return page.evaluate(() => window.__terminalInputs); }

test('native terminal paste previews unsafe text and cancellation sends nothing', async ({page}) => {
    await setup(page);
    await nativePaste(page, 'echo safe\necho <img src=x>\u001b[31m\n');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await expect(page.locator('#terminalPastePreview')).toContainText('[ESC]');
    await expect(page.locator('#terminalPastePreview img')).toHaveCount(0);
    expect(await inputs(page)).toEqual([]);
    await page.locator('#terminalPasteCancel').click();
    expect(await inputs(page)).toEqual([]);
});

test('safe single-line paste stays fast and confirmed paste preserves bracketed mode', async ({page}) => {
    await setup(page);
    await nativePaste(page, 'pwd');
    expect((await inputs(page)).map(item => item.data)).toEqual(['pwd']);
    await page.evaluate(() => new Promise(resolve => TerminalManager.terminals['safe-one'].write('\u001b[?2004h', resolve)));
    await nativePaste(page, 'one\r\ntwo\n');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await page.locator('#terminalPasteTrim').check();
    await page.locator('#terminalPasteConfirm').click();
    expect((await inputs(page)).map(item => item.data)).toEqual(['pwd', '\u001b[200~one\rtwo\u001b[201~']);
});

test('Enter confirms a reviewed terminal paste', async ({page}) => {
    await setup(page);
    await nativePaste(page, 'echo one\necho two');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await expect(page.locator('#terminalPasteConfirm')).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    await expect.poll(async () => (await inputs(page)).map(item => item.data)).toEqual(['echo one\recho two']);
});

test('switching away and back cancels pending paste instead of retargeting', async ({page}) => {
    await setup(page);
    await connect(page, 'safe-two', 'beta.example');
    await page.evaluate(() => SessionManager.switchSession('safe-one'));
    await nativePaste(page, 'first\nsecond');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await page.evaluate(() => {SessionManager.switchSession('safe-two'); SessionManager.switchSession('safe-one');});
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    expect(await inputs(page)).toEqual([]);
});

test('broadcast selects concrete recipients and never includes a newly opened session', async ({page}) => {
    await setup(page);
    await page.locator('#broadcastToggleBtn').click();
    await expect(page.locator('#broadcastRecipientDialog')).toBeVisible();
    await expect(page.locator('#broadcastRecipientList')).toContainText('ops@alpha.example:22');
    await page.locator('#broadcastRecipientList input').first().check();
    await page.locator('#broadcastRecipientApply').click();
    await connect(page, 'safe-two', 'beta.example');
    await page.locator('#broadcastInput').fill('whoami');
    await page.locator('#broadcastSendBtn').click();
    await expect.poll(async () => (await inputs(page)).length).toBe(1);
    expect(await inputs(page)).toEqual([expect.objectContaining({session_id: 'safe-one', data: 'whoami\r'})]);
    await page.evaluate(() => SessionManager.updateSessionStatus('safe-one', 'disconnected'));
    await expect(page.locator('#broadcastSendBtn')).toBeDisabled();
    await expect(page.locator('#broadcastSelectionStatus')).toContainText('changed');
});

test('palette clipboard paste is guarded and an outstanding read cannot follow a session switch', async ({page}) => {
    await setup(page);
    await connect(page, 'safe-two', 'beta.example');
    await page.evaluate(() => {
        SessionManager.switchSession('safe-one');
        Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
            readText: () => new Promise(resolve => {window.__resolveClipboard = resolve;})
        }});
    });
    await page.locator('#shellSearchBtn').click();
    await page.locator('#commandPaletteInput').fill('Paste Clipboard');
    await page.locator('[data-palette-id="paste-clipboard"]').click();
    await expect.poll(() => page.evaluate(() => typeof window.__resolveClipboard)).toBe('function');
    await page.evaluate(() => {
        SessionManager.switchSession('safe-two');
        SessionManager.switchSession('safe-one');
        window.__resolveClipboard('one\ntwo');
    });
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    expect(await inputs(page)).toEqual([]);
    await page.locator('#shellSearchBtn').click();
    await page.locator('#commandPaletteInput').fill('Paste Clipboard');
    await page.locator('[data-palette-id="paste-clipboard"]').click();
    await page.evaluate(() => window.__resolveClipboard('one\ntwo'));
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await page.locator('#terminalPasteConfirm').click();
    expect((await inputs(page)).map(item => item.data)).toEqual(['one\rtwo']);
});

test('disconnect cancels paste and cannot revive it after reconnect', async ({page}) => {
    await setup(page);
    await nativePaste(page, 'one\ntwo');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await page.evaluate(() => SessionManager.updateSessionStatus('safe-one', 'disconnected'));
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    await page.evaluate(() => SessionManager.updateSessionStatus('safe-one', 'connected'));
    expect(await inputs(page)).toEqual([]);
});

test('mobile command-field paste previews original line breaks before browser sanitization', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await setup(page);
    await page.locator('#mobileCommandToggle').click();
    await nativePaste(page, 'one\ntwo\n', '#mobileInput');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    expect(await inputs(page)).toEqual([]);
    await page.locator('#terminalPasteCancel').click();
    await nativePaste(page, 'one\ntwo\n', '#mobileInput');
    await page.locator('#terminalPasteTrim').check();
    await page.locator('#terminalPasteConfirm').click();
    expect((await inputs(page)).map(item => item.data)).toEqual(['one\rtwo']);
});

for (const viewport of [{width:1440, height:960}, {width:390, height:844}]) {
    test(`terminal safety fits ${viewport.width}px with identical recipient endpoints`, async ({page}) => {
        await page.setViewportSize(viewport);
        await setup(page);
        await connect(page, 'safe-two', 'alpha.example');
        await page.evaluate(async () => {SessionManager.switchSession('safe-one'); await window.i18n.setLanguage('de');});
        await page.evaluate(() => BroadcastInput.show());
        const dialog = page.locator('#broadcastRecipientDialog');
        await expect(dialog).toBeVisible();
        await expect(dialog.locator('input[type=checkbox]')).toHaveCount(2);
        const labels = await dialog.locator('.terminal-recipient').allTextContents();
        expect(labels[0]).toContain('safe-one');
        expect(labels[1]).toContain('safe-two');
        await reviewScreenshot(page, {path:test.info().outputPath(`broadcast-${viewport.width}.png`), animations:'disabled'});
        let rect = await dialog.boundingBox();
        expect(rect.x).toBeGreaterThanOrEqual(0);
        expect(rect.x + rect.width).toBeLessThanOrEqual(viewport.width);
        await page.locator('#broadcastRecipientCancel').click();
        await nativePaste(page, 'printf "Example output"\nwhoami\u001b[31m\n');
        await expect(page.locator('#terminalPasteDialog')).toBeVisible();
        await reviewScreenshot(page, {path:test.info().outputPath(`paste-${viewport.width}.png`), animations:'disabled'});
        rect = await page.locator('#terminalPasteDialog').boundingBox();
        expect(rect.x).toBeGreaterThanOrEqual(0);
        expect(rect.x + rect.width).toBeLessThanOrEqual(viewport.width);
        expect(rect.y + rect.height).toBeLessThanOrEqual(viewport.height);
        await page.keyboard.press('Escape');
        await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
        expect(await inputs(page)).toEqual([]);
    });
}

async function closeNotifications(page) {
    const notices = page.locator('#notificationContainer .notification');
    for (let round = 0; round < 10 && await notices.count(); round += 1) {
        // A timed notice may vanish between the count and the click.
        await notices.first().locator('.notification-close').click({timeout: 2000}).catch(() => {});
    }
    await expect(notices).toHaveCount(0);
}

async function selectBroadcastRecipients(page) {
    await page.locator('#broadcastToggleBtn').click();
    for (const checkbox of await page.locator('#broadcastRecipientList input').all()) await checkbox.check();
    await page.locator('#broadcastRecipientApply').click();
}

test('native multiline broadcast paste preserves its draft and reviews all recipients before send', async ({page}) => {
    await setup(page);
    await connect(page, 'safe-two', 'beta.example');
    await selectBroadcastRecipients(page);
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.evaluate(() => navigator.clipboard.writeText('printf first\nprintf second\n'));
    await page.locator('#broadcastInput').focus();
    await page.keyboard.press('Control+v');
    await expect(page.locator('#broadcastInput')).toHaveValue('printf first\nprintf second\n');
    expect(await inputs(page)).toEqual([]);
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    await page.locator('#broadcastSendBtn').click();
    await expect(page.locator('#terminalPasteTitle')).toHaveText('Review broadcast input');
    await expect(page.locator('#terminalPasteTarget')).toContainText('ops@alpha.example:22');
    await expect(page.locator('#terminalPasteTarget')).toContainText('ops@beta.example:22');
    await expect(page.locator('#terminalPasteConfirm')).toHaveText('Send to selected');
    await expect(page.locator('#terminalPasteCancel')).toBeFocused();
    await page.locator('#terminalPasteCancel').click();
    await expect(page.locator('#broadcastInput')).toHaveValue('printf first\nprintf second\n');
    expect(await inputs(page)).toEqual([]);
    await page.locator('#broadcastSendBtn').click();
    await page.locator('#terminalPasteTrim').check();
    await page.locator('#terminalPasteConfirm').click();
    await expect.poll(async () => (await inputs(page)).length).toBe(2);
    expect(await inputs(page)).toEqual([
        expect.objectContaining({session_id:'safe-one', data:'printf first\rprintf second\r'}),
        expect.objectContaining({session_id:'safe-two', data:'printf first\rprintf second\r'}),
    ]);
    await expect(page.locator('#broadcastInput')).toHaveValue('');
});

test('broadcast control paste and recipient changes cancel without sending or clearing the draft', async ({page}) => {
    await setup(page);
    await connect(page, 'safe-two', 'beta.example');
    await selectBroadcastRecipients(page);
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.evaluate(() => navigator.clipboard.writeText('printf test\u001b[31m'));
    await page.locator('#broadcastInput').focus();
    await page.keyboard.press('Control+v');
    await expect(page.locator('#broadcastInput')).toHaveValue('printf test\u001b[31m');
    await page.locator('#broadcastSendBtn').click();
    await expect(page.locator('#terminalPastePreview')).toContainText('[ESC]');
    await page.evaluate(() => BroadcastInput.selectRecipients(['safe-one']));
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    expect(await inputs(page)).toEqual([]);
    await expect(page.locator('#broadcastInput')).toHaveValue('printf test\u001b[31m');
    // The notices about the cancelled send can cover the send button.
    await expect(page.locator('#notificationContainer .notification').filter({hasText: 'Recipients changed'})).toBeVisible();
    await closeNotifications(page);
    await page.locator('#broadcastSendBtn').click();
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await page.evaluate(() => {
        SessionManager.updateSessionStatus('safe-one', 'disconnected');
        SessionManager.updateSessionStatus('safe-one', 'connected');
    });
    await expect(page.locator('#terminalPasteDialog')).not.toBeVisible();
    expect(await inputs(page)).toEqual([]);
    await expect(page.locator('#broadcastInput')).toHaveValue('printf test\u001b[31m');
});

test('the right mouse button pastes until the setting is turned off', async ({page}) => {
    // Reports whether the browser menu would open.
    const rightClick = async (id, modifiers = []) => {
        await page.evaluate(() => {
            window.__browserMenu = new Promise(resolve => window.addEventListener('contextmenu',
                event => setTimeout(() => resolve(!event.defaultPrevented)), {once: true, capture: true}));
        });
        await page.locator(`#terminal-${id} .xterm-screen`).click({button: 'right', modifiers, position: {x: 40, y: 40}});
        return page.evaluate(() => window.__browserMenu);
    };
    const clipboard = text => page.evaluate(text => {
        Object.defineProperty(navigator, 'clipboard', {configurable: true, value: text === null
            ? undefined : {readText: async () => text}});
    }, text);
    const write = text => page.evaluate(text => new Promise(resolve => TerminalManager.terminals['safe-one'].write(text, resolve)), text);
    // Mouse reports are input as well; only pasted text counts here.
    const pasted = async () => (await inputs(page)).map(item => [item.session_id, item.data]).filter(([, data]) => !data.startsWith('\u001b[<'));

    await setup(page);
    await clipboard('pwd');
    expect(await rightClick('safe-one', ['Shift'])).toBe(true);
    expect(await pasted()).toEqual([]);
    expect(await rightClick('safe-one')).toBe(false);
    await expect.poll(pasted).toEqual([['safe-one', 'pwd']]);

    // Without clipboard access, as on plain HTTP, the browser menu stays.
    await clipboard(null);
    expect(await rightClick('safe-one')).toBe(true);

    await clipboard('one\ntwo');
    await rightClick('safe-one');
    await expect(page.locator('#terminalPasteDialog')).toBeVisible();
    await page.locator('#terminalPasteCancel').click();
    expect(await pasted()).toHaveLength(1);

    // tmux and other programs that use the mouse keep the plain right click.
    await clipboard('id');
    await write('\u001b[?1000h\u001b[?1006h');
    await rightClick('safe-one');
    expect(await pasted()).toHaveLength(1);
    expect(await rightClick('safe-one', ['Shift'])).toBe(false);
    await expect.poll(pasted).toEqual([['safe-one', 'pwd'], ['safe-one', 'id']]);
    await write('\u001b[?1000l');

    // In a split view the text goes to the terminal under the pointer.
    await page.evaluate(() => SessionManager.setSplitLayout(2));
    await connect(page, 'safe-two', 'beta.example');
    await page.evaluate(() => {
        SessionManager.assignSessionToPane('safe-one', 0);
        SessionManager.assignSessionToPane('safe-two', 1);
        SessionManager.switchSession('safe-one');
    });
    await clipboard('ls');
    await rightClick('safe-two');
    await expect.poll(async () => (await pasted()).at(-1)).toEqual(['safe-two', 'ls']);
    expect(await page.evaluate(() => SessionManager.getActiveSession())).toBe('safe-two');

    await page.goto('/settings#preferences');
    const input = page.locator('#pasteOnRightClickInput');
    await expect(input).toBeChecked();
    await input.uncheck();
    await expect(page.locator('#settingsPreferenceStatus')).toHaveText('Setting saved.');
    await page.reload();
    await expect(input).not.toBeChecked();
    await page.goto('/');
    await waitForInventory(page);
    await openWorkspace(page);
    await setup(page, false);
    await clipboard('pwd');
    expect(await rightClick('safe-one')).toBe(true);
    expect(await pasted()).toEqual([]);
});

test('a refused clipboard read explains itself and a blocked one keeps the browser menu', async ({page}) => {
    const rightClick = async () => {
        await page.evaluate(() => {
            window.__browserMenu = new Promise(resolve => window.addEventListener('contextmenu',
                event => setTimeout(() => resolve(!event.defaultPrevented)), {once: true, capture: true}));
        });
        await page.locator('#terminal-safe-one .xterm-screen').click({button: 'right', position: {x: 40, y: 40}});
        return page.evaluate(() => window.__browserMenu);
    };
    const notices = page.locator('#notificationContainer .notification');

    // Headless Chromium dismisses the permission prompt, as a user can.
    await setup(page);
    expect(await rightClick()).toBe(false);
    await expect(notices.filter({hasText: 'did not allow reading the clipboard'})).toBeVisible();
    await closeNotifications(page);

    // Granting only the write permission blocks reading for this site.
    await page.context().grantPermissions(['clipboard-write']);
    await expect.poll(() => page.evaluate(() => TerminalManager.clipboardReadPermission.state)).toBe('denied');
    expect(await rightClick()).toBe(true);
    await expect(notices).toHaveCount(0);
    expect(await inputs(page)).toEqual([]);
});

test('on a Mac, Option takes the mouse back from a remote program', async ({page}) => {
    await page.addInitScript(() => {
        Object.defineProperty(Navigator.prototype, 'platform', {get: () => 'MacIntel'});
        Object.defineProperty(Navigator.prototype, 'userAgentData', {get: () => undefined});
    });
    await setup(page);
    await page.evaluate(() => {
        window.__copied = [];
        TerminalManager.writeTextToClipboard = async text => { window.__copied.push(text); };
        Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {readText: async () => 'id'}});
        return new Promise(resolve => TerminalManager.terminals['safe-one'].write('\u001b[2J\u001b[Hfirst-word second\u001b[?1000h\u001b[?1006h', resolve));
    });
    const screen = page.locator('#terminal-safe-one .xterm-screen');
    await screen.click({button: 'right', modifiers: ['Alt'], position: {x: 40, y: 40}});
    await expect.poll(async () => (await inputs(page)).map(item => item.data)).toEqual(['id']);

    const box = await screen.boundingBox();
    await page.keyboard.down('Alt');
    await page.mouse.move(box.x + 2, box.y + 8);
    await page.mouse.down();
    await page.mouse.move(box.x + 300, box.y + 8, {steps: 4});
    await page.mouse.up();
    await page.keyboard.up('Alt');
    expect(await page.evaluate(() => window.__copied)).toEqual(['first-word second']);
    expect(await inputs(page)).toHaveLength(1);

    // Shift does not take the click back, so the program gets it and nothing is pasted.
    await screen.click({button: 'right', modifiers: ['Shift'], position: {x: 40, y: 40}});
    const rest = (await inputs(page)).slice(1).map(item => item.data);
    expect(rest.length).toBeGreaterThan(0);
    expect(rest.every(data => data.startsWith('\u001b[<'))).toBe(true);
});
