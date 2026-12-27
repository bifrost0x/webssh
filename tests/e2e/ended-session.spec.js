const { test, expect } = require('playwright/test');
const { login } = require('./helpers');

test('an ended session stays readable and Retry continues at the password', async ({ page }) => {
    await login(page);
    await page.evaluate(() => {
        const id = SessionManager.createSession({
            session_id: 'ended', host: 'ended.example', port: 22, username: 'ops', auth_type: 'password',
        });
        SessionManager.assignSessionToPane(id, 0);
    });
    // The terminal clears itself once while it attaches to the pane.
    await page.waitForFunction(() => window.TerminalManager.terminalReady.ended === true);
    await page.evaluate(() => new Promise(resolve => {
        const lines = Array.from({ length: 200 }, (_, index) => `line ${index}`).join('\r\n');
        window.TerminalManager.terminals.ended.write(lines, resolve);
    }));
    await page.evaluate(() => SessionManager.updateSessionStatus('ended', 'disconnected', 'Connection closed'));

    const bar = page.locator('.terminal-pane .session-overlay');
    await expect(bar).toBeVisible();
    await expect(bar).toHaveCSS('backdrop-filter', 'none');
    await expect.poll(async () => {
        const [screen, overlay] = [await page.locator('.terminal-pane .xterm-screen').boundingBox(), await bar.boundingBox()];
        return screen.y + screen.height <= overlay.y;
    }).toBe(true);
    expect(await page.evaluate(() => {
        const terminal = window.TerminalManager.terminals.ended;
        const buffer = terminal.buffer.active;
        return buffer.getLine(buffer.viewportY + terminal.rows - 1).translateToString(true);
    })).toBe('line 199');

    await bar.getByRole('button', { name: 'Retry' }).click();
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(page.locator('#hostInput')).toHaveValue('ended.example');
    await expect(page.locator('#passwordInput')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#connectionModal')).not.toHaveClass(/show/);
});

test('closing a tmux tab whose connection dropped asks, and a held Enter does not answer', async ({ page }) => {
    await login(page);
    const drop = () => page.evaluate(() => {
        const id = SessionManager.createSession({
            session_id: 'dropped', host: 'dropped.example', port: 22, username: 'ops', auth_type: 'password',
            use_tmux: true, tmux_session_name: 'webssh_ops_7',
        });
        SessionManager.assignSessionToPane(id, 0);
        SessionManager.updateSessionStatus(id, 'disconnected', 'Connection closed');
    });
    await page.evaluate(() => {
        const emit = socket.emit.bind(socket);
        window.closeRequests = [];
        socket.emit = (event, data, ...rest) => {
            if (event !== 'ssh_disconnect') return emit(event, data, ...rest);
            window.closeRequests.push(data);
            setTimeout(() => rest[0]?.({ success: true }), 0);
            return socket;
        };
    });
    await drop();
    await page.waitForFunction(() => performance.now() > SessionManager.sessions.dropped.endedKeysFrom);
    await page.locator('#terminal-dropped .xterm-helper-textarea').focus();
    const dialog = page.locator('dialog.confirm-dialog');
    await page.keyboard.down('Enter');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Close and keep' })).toBeFocused();
    // On a phone the longest labels wrap to rows instead of being cut off.
    const size = page.viewportSize();
    for (const width of [390, 320]) {
        await page.setViewportSize({ width, height: 700 });
        for (const lang of ['de', 'fr', 'en']) {
            const cut = await dialog.locator('.btn').evaluateAll(async (buttons, language) => {
                await window.i18n.setLanguage(language);
                const text = key => window.i18n.t(key);
                ['common.cancel', 'session.offerRemove', 'session.tmuxKeep'].forEach((key, index) => { buttons[index].textContent = text(key); });
                return buttons.filter(button => button.scrollWidth > button.clientWidth + 1).map(button => button.textContent);
            }, lang);
            expect(cut).toEqual([]);
        }
    }
    await page.setViewportSize(size);
    await page.keyboard.down('Enter');
    await page.keyboard.down('Enter');
    await expect(dialog).toBeVisible();
    await page.keyboard.up('Enter');
    await page.keyboard.press('Enter');
    await expect(page.locator('#tab-dropped')).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => SessionManager.getDetachedSessions().map(offer => offer.session_id))).toEqual(['dropped']);

    await page.evaluate(() => SessionManager.forgetDetached('dropped'));
    await drop();
    await page.locator('#terminal-dropped .session-overlay').getByRole('button', { name: 'Close tab' }).click();
    await dialog.getByRole('button', { name: 'Remove from WebSSH' }).click();
    await expect(page.locator('#tab-dropped')).toHaveCount(0);
    expect(await page.evaluate(() => SessionManager.getDetachedSessions())).toEqual([]);
    expect(await page.evaluate(() => window.closeRequests)).toEqual([
        { session_id: 'dropped', detach: true }, { session_id: 'dropped', detach: true },
        { session_id: 'dropped', detach: true }, { session_id: 'dropped', forget: true },
    ]);
});

test('R retries and Enter closes the tab of an ended session, but not while a line is being typed', async ({ page }) => {
    await login(page);
    await page.evaluate(() => {
        for (const name of ['other', 'ended']) {
            SessionManager.createSession({
                session_id: name, host: `${name}.example`, port: 22, username: 'ops', auth_type: 'password',
            });
        }
        SessionManager.assignSessionToPane('ended', 0);
        SessionManager.switchSession('ended');
    });
    await page.waitForFunction(() => window.TerminalManager.terminalReady.ended === true);
    const terminal = page.locator('#terminal-ended .xterm-helper-textarea');
    const modal = page.locator('#connectionModal');
    await terminal.focus();

    // A connected session gets both keys as input.
    await page.keyboard.press('r');
    await page.keyboard.press('Enter');
    await expect(modal).not.toHaveClass(/show/);

    await page.evaluate(() => SessionManager.updateSessionStatus('ended', 'disconnected', 'Connection closed'));
    const bar = page.locator('#terminal-ended .session-overlay');
    await expect(bar.getByRole('button', { name: 'Retry' })).toHaveAttribute('aria-keyshortcuts', 'R');
    await expect(bar.getByRole('button', { name: 'Close tab' })).toHaveAttribute('aria-keyshortcuts', 'Enter');
    await page.keyboard.type('ls -lar');
    await page.keyboard.press('Enter');
    await expect(bar).toBeVisible();
    await expect(modal).not.toHaveClass(/show/);

    const quiet = () => page.waitForFunction(() => performance.now() > SessionManager.sessions.ended.endedKeysFrom);
    await quiet();
    await page.keyboard.press('Control+r');
    await expect(modal).not.toHaveClass(/show/);
    await page.keyboard.press('r');
    await expect(modal).toHaveClass(/show/);
    await expect(page.locator('#hostInput')).toHaveValue('ended.example');
    await page.keyboard.press('Escape');
    await expect(modal).not.toHaveClass(/show/);

    // Nothing typed after the close reaches the other host, a held Enter included.
    await terminal.focus();
    await page.evaluate(() => {
        window.sentInput = [];
        window.SSHInput.send = (session, data) => window.sentInput.push([session, data]);
    });
    await page.keyboard.down('Enter');
    await expect(page.locator('#terminal-ended')).toHaveCount(0);
    await expect(page.locator('#tab-other')).toBeFocused();
    await page.keyboard.down('Enter');
    await page.keyboard.up('Enter');
    await page.keyboard.type('ls -la');
    expect(await page.evaluate(() => window.sentInput)).toEqual([]);

    // A new Enter opens the tab.
    await page.keyboard.press('Enter');
    await expect(page.locator('#terminal-other .xterm-helper-textarea')).toBeFocused();
});
