const { test, expect } = require('playwright/test');
const { login, reviewScreenshot } = require('./helpers');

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
            if (event === 'tmux_resumable') {
                setTimeout(() => rest[0]({ success: true, live: false }), 0);
                return socket;
            }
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
        { session_id: 'dropped', detach: true }, { session_id: 'dropped', forget: true },
    ]);
});

test('a kept tmux session stays under Continue working when WebSSH reconnects', async ({ page }) => {
    await login(page);
    const offer = { session_id: 'kept', host: 'kept.example', port: 22, username: 'ops', auth_type: 'key', key_id: 'k', tmux_session_name: 'webssh_kept' };
    const state = () => page.evaluate(() => [Object.keys(SessionManager.sessions), SessionManager.getDetachedSessions().map(item => item.session_id)]);
    await page.evaluate(data => {
        SessionManager.detachedSessions.kept = data;
        socket.listeners('persistent_session_available').forEach(listener => listener(data));
    }, offer);
    expect(await state()).toEqual([[], ['kept']]);
    // After a reload nothing is kept in the page, so the offer opens its tab.
    await page.evaluate(data => { SessionManager.detachedSessions = {}; socket.listeners('persistent_session_available').forEach(listener => listener(data)); }, offer);
    expect(await state()).toEqual([['kept'], []]);
});

async function keepTwo(page) {
    await page.evaluate(() => {
        const emit = socket.emit.bind(socket);
        window.removals = [];
        socket.emit = (event, data, ...rest) => {
            if (event !== 'ssh_disconnect') return emit(event, data, ...rest);
            window.removals.push(data);
            setTimeout(() => rest[0]?.({ success: true }), 0);
            return socket;
        };
        for (const [id, name] of [['one', 'Nightly build with a rather long session name'], ['two', 'Backup']]) {
            SessionManager.detachedSessions[id] = { session_id: id, host: `${id}.example`, port: 22, username: 'ops',
                auth_type: 'key', key_id: 'k', display_name: name, tmux_session_name: `webssh_${id}` };
        }
        SessionManager.notifyWorkspaceChange();
        SessionManager.refreshEmptyPanes();
    });
}

for (const surface of ['overview', 'pane']) {
    test(`a kept session can be removed under Continue working: ${surface}`, async ({ page }, testInfo) => {
        await login(page, 'e2e_admin', { workspace: surface === 'pane' });
        await keepTwo(page);
        const area = page.locator(surface === 'pane' ? '.terminal-pane.active .profile-launcher' : '#overviewShortcuts');
        const remove = area.getByRole('button', { name: /^Remove from WebSSH: / });
        await expect(remove).toHaveCount(2);
        for (const width of [1440, 390, 320]) {
            await page.setViewportSize({ width, height: 800 });
            await remove.first().scrollIntoViewIfNeeded();
            const fits = await remove.evaluateAll(buttons => buttons.map(button => {
                const [own, entry, row] = [button, button.previousElementSibling, button.parentElement].map(item => item.getBoundingClientRect());
                return own.width >= 44 && own.height >= 44 && entry.right <= own.left + 0.5 && own.right <= row.right + 0.5
                    && row.right <= document.documentElement.clientWidth;
            }));
            expect(fits, `${width}px`).toEqual([true, true]);
            await reviewScreenshot(page, { path: testInfo.outputPath(`kept-${surface}-${width}.png`) });
        }
        const dialog = page.locator('dialog.confirm-dialog');
        await remove.first().focus();
        await page.keyboard.press('Enter');
        await expect(dialog).toContainText('Nightly build');
        await page.keyboard.press('Escape');
        await expect(dialog).toHaveCount(0);
        await expect(remove).toHaveCount(2);
        await expect(remove.first()).toBeFocused();
        for (const left of [1, 0]) {
            await page.keyboard.press('Enter');
            await dialog.getByRole('button', { name: 'Remove from WebSSH' }).press('Enter');
            await expect(remove).toHaveCount(left);
            if (left) await expect(remove.first()).toBeFocused();
            // The focus stays on the page, not on its body.
            expect(await page.evaluate(() => document.activeElement !== document.body)).toBe(true);
        }
        expect(await page.evaluate(() => window.removals)).toEqual([
            { session_id: 'one', forget: true }, { session_id: 'two', forget: true },
        ]);
        expect(await page.evaluate(() => Object.keys(SessionManager.sessions))).toEqual([]);
        await expect(page.locator('.notification').last()).toContainText('tmux kill-session -t webssh_two');
    });
}

test('a resume that started an empty tmux session says so', async ({ page }) => {
    await login(page);
    const connect = (id, recreated) => page.evaluate(([session, tmux_recreated]) => {
        socket.listeners('ssh_connected').forEach(listener => listener({
            session_id: session, client_request_id: `reconnect_${session}`, host: 'h.example', port: 22, username: 'ops',
            auth_type: 'key', use_tmux: true, tmux_session_name: `webssh_${session}`, ...(tmux_recreated ? { tmux_recreated } : {}),
        }));
    }, [id, recreated]);
    const notice = page.locator('.notification', { hasText: 'The old session no longer exists. A new one was started.' });
    await connect('same', false);
    await expect(page.locator('#tab-same')).toBeVisible();
    await expect(notice).toHaveCount(0);
    await connect('empty', true);
    await expect(notice).toHaveCount(1);
});

test('the tab of an ended share says why it ended', async ({ page }) => {
    await login(page);
    for (const [id, reason, text] of [
        ['expired', 'The share of this host has expired', 'The share of this host has expired. Ask its owner to share it again.'],
        ['ended', 'This host is no longer shared with you', 'This host is no longer shared with you.'],
    ]) {
        await page.evaluate(([session, why]) => {
            SessionManager.assignSessionToPane(SessionManager.createSession({
                session_id: session, host: 'shared.example', port: 22, username: 'ops', auth_type: 'password', profile_id: 'share:s1',
            }), 0);
            socket.listeners('ssh_disconnected').forEach(listener => listener({ session_id: session, reason: why }));
        }, [id, reason]);
        await expect(page.locator(`#terminal-${id} .session-overlay p`).first()).toHaveText(text);
        await expect(page.locator('.notification', { hasText: `Session disconnected: ${text}` })).toHaveCount(1);
    }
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
