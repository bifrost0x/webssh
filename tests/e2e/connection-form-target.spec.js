const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

const host = {host: 'ended.example', port: 22, username: 'ops'};

// The page with every connection request recorded instead of sent.
async function recordConnections(page) {
    await login(page);
    await page.evaluate(() => {
        const emit = socket.emit.bind(socket);
        window.__sent = [];
        window.__dispatch = (event, data) => socket.listeners(event).forEach(listener => listener(data));
        socket.emit = (event, payload, ...rest) => {
            if (!/^(ssh_connect|ssh_connect_cancel|quick_connect|ssh_auth_banner_decision)$/.test(event)) return emit(event, payload, ...rest);
            window.__sent.push([event, payload]);
            if (event === 'ssh_connect_cancel') rest[0]?.({success: true, cancelled: true});
            return socket;
        };
    });
}

const endedSession = page => page.evaluate(target => {
    SessionManager.createSession({session_id: 'ended', ...target, auth_type: 'password'});
    SessionManager.updateSessionStatus('ended', 'disconnected', 'Connection closed');
}, host);

test('a terminal reconnect after a failed files connection opens a terminal', async ({page}) => {
    await recordConnections(page);
    await endedSession(page);
    await page.evaluate(() => {
        window.startConnection({host: 'down.example', port: 22, username: 'ops', auth_type: 'key', key_id: 'k'}, {files: true, pane: 'left'});
        window.__dispatch('quick_connect_error', {client_request_id: window.__sent[0][1].client_request_id, error: 'refused'});
        SessionManager.retryEndedSession('ended');
    });
    await page.locator('#passwordInput').fill('secret');
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__sent.map(([event]) => event))).toEqual(['quick_connect', 'ssh_connect']);
});

test('a terminal reconnect does not show the dialog of a files connection', async ({page}) => {
    await recordConnections(page);
    await endedSession(page);
    await page.evaluate(() => window.openConnectionModalForPane({files: true, pane: 'left'}));
    await page.locator('#cancelConnectionBtn').click();
    await page.evaluate(() => SessionManager.retryEndedSession('ended'));
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(page.locator('#connectionModalTitle')).toHaveAttribute('data-i18n', 'connection.newSSHConnection');
    await expect(page.locator('#connectionForm')).not.toHaveClass(/connection-for-files/);
});

test('two banners at once are both asked', async ({page}) => {
    await recordConnections(page);
    await page.evaluate(() => {
        for (const id of ['first', 'second']) {
            window.__dispatch('ssh_auth_banner', {prompt_id: id, client_request_id: `reconnect_${id}`,
                banner: `Policy ${id}`, host: `${id}.example`, port: 22});
        }
    });
    const modal = page.locator('#sshAuthBannerModal');
    await expect(modal).toHaveClass(/show/);
    await expect(page.locator('#sshAuthBannerText')).toHaveText('Policy first');
    await page.locator('#sshAuthBannerContinue').click();
    await expect(page.locator('#sshAuthBannerText')).toHaveText('Policy second');
    await expect(modal).toHaveClass(/show/);
    // A click right after the last one is not taken as an answer.
    await page.waitForTimeout(500);
    await page.locator('#sshAuthBannerContinue').click();
    await expect(modal).not.toHaveClass(/show/);
    expect(await page.evaluate(() => window.__sent.map(([, data]) => [data.prompt_id, data.accepted])))
        .toEqual([['first', true], ['second', true]]);
});

test('a double click on Continue does not accept the next banner', async ({page}) => {
    await recordConnections(page);
    await page.evaluate(() => {
        for (const id of ['first', 'second']) {
            window.__dispatch('ssh_auth_banner', {prompt_id: id, client_request_id: `reconnect_${id}`,
                banner: `Policy ${id}`, host: `${id}.example`, port: 22});
        }
    });
    const box = await page.locator('#sshAuthBannerContinue').boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    for (const clickCount of [1, 2]) {
        await page.mouse.down({clickCount});
        await page.mouse.up({clickCount});
        // As slow as a person: without it the opening dialog swallows the second click.
        await page.waitForTimeout(150);
    }
    await expect(page.locator('#sshAuthBannerText')).toHaveText('Policy second');
    await expect(page.locator('#sshAuthBannerModal')).toHaveClass(/show/);
    expect(await page.evaluate(() => window.__sent.map(([, data]) => data.prompt_id))).toEqual(['first']);
});

const sessionIds = page => page.evaluate(() => Object.keys(SessionManager.sessions));

// The offer of a detached tmux session. With a key it is resumed right away,
// with a password the form asks first.
const resume = (page, data = {auth_type: 'key', key_id: 'k'}) => page.evaluate(offer => {
    ProfileManager.setKeys([{id: 'k', name: 'k', usable: true}]);
    SessionManager.showPersistentSessionTab(offer);
    SessionManager.requestReconnect('kept');
}, {session_id: 'kept', ...host, tmux_session_name: 'webssh_ops_1', display_name: 'Deploy',
    reconnect_route_known: true, ...data});

const answer = (page, event, data = {}) => page.evaluate(([name, payload]) => {
    const attempt = window.__sent.findLast(([sent]) => sent === 'ssh_connect')[1];
    window.__dispatch(name, {client_request_id: attempt.client_request_id, ...payload});
}, [event, data]);

const live = {session_id: 'live', ...host, auth_type: 'key', key_id: 'k', use_tmux: true, tmux_session_name: 'webssh_ops_1'};

test('a failed resume keeps the tmux session on offer', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    await answer(page, 'ssh_error', {error: 'refused'});
    expect(await sessionIds(page)).toEqual(['kept']);
    expect(await page.evaluate(() => SessionManager.paneAssignments[0])).toBe('kept');
    // It can be resumed again, under its name.
    await page.evaluate(() => SessionManager.requestReconnect('kept'));
    const [first, second] = await page.evaluate(() => window.__sent.map(([, data]) => ({...data, client_request_id: null})));
    expect(second).toEqual(first);
    expect(second.display_name).toBe('Deploy');
});

test('a refused key is explained and the next reconnect asks for another sign-in', async ({page}) => {
    await recordConnections(page);
    await page.evaluate(offer => {
        ProfileManager.setKeys([{id: 'k', name: 'k', usable: true}]);
        SessionManager.showPersistentSessionTab(offer);
    }, {session_id: 'kept', ...host, auth_type: 'key', key_id: 'k', tmux_session_name: 'webssh_ops_1', reconnect_route_known: true});
    await page.locator('#terminal-kept .session-overlay').getByRole('button', {name: 'Reconnect'}).click();
    await expect.poll(() => page.evaluate(() => window.__sent.length)).toBe(1);
    await answer(page, 'ssh_error', {error: 'Authentication failed.', code: 'auth_failed', details: {hop: 'target'}, route: {host: host.host}});
    await expect(page.locator('.notification').filter({hasText: 'ended.example refused the sign-in.'}).first()).toBeVisible();
    const card = page.locator('#terminal-kept .session-overlay');
    await expect(card).toContainText('Sign-in refused');
    await expect(card).toContainText('ops@ended.example');
    await expect(card.getByRole('button', {name: 'Reconnect'})).toBeFocused();
    await card.getByRole('button', {name: 'Reconnect'}).click();
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(page.locator('#connectionError')).toContainText('The host refused the last sign-in.');
    await expect(page.locator('#keySelect')).toBeFocused();
    await expect(page.locator('.notification')).toHaveCount(0);
    expect(await page.evaluate(() => window.__sent.length)).toBe(1);

    // The form may send the same key again, once the host accepts it.
    await expect(page.locator('#keySelect')).toHaveValue('k');
    await expect(page.locator('#keyHint')).not.toContainText('Select SSH Key');
    await expect(page.locator('#connectionError')).toBeVisible();
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__sent.length)).toBe(2);
    expect(await page.evaluate(() => window.__sent[1][1].reconnect_tmux_name)).toBe('webssh_ops_1');
    await answer(page, 'ssh_connected', live);
    expect(await page.evaluate(() => SessionManager.reconnectPlan(SessionManager.sessions.live).mode)).toBe('direct');
});

test('the form says why a tab with a deleted key asks', async ({page}) => {
    await recordConnections(page);
    await resume(page, {auth_type: 'key', key_id: 'deleted'});
    await expect(page.locator('#connectionError')).toContainText('no longer saved');
    await expect(page.locator('#keySelect')).toBeFocused();
    await page.locator('#keySelect').selectOption('k');
    await expect(page.locator('#connectionError')).toBeHidden();
});

test('a cancelled resume keeps the tmux session on offer', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    await page.evaluate(() => window.dispatchEvent(new CustomEvent('ssh-connection-cancel-requested',
        {detail: {requestId: window.__sent[0][1].client_request_id}})));
    expect(await sessionIds(page)).toEqual(['kept']);
});

test('a resumed tmux session replaces its offer', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    await answer(page, 'ssh_connected', live);
    expect(await sessionIds(page)).toEqual(['live']);
    await answer(page, 'ssh_error', {error: 'late'});
    expect(await sessionIds(page)).toEqual(['live']);
});

test('a resume cut off by a lost connection leaves one tab', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    // The server had connected it already.
    await page.evaluate(data => {
        window.__dispatch('disconnect', 'transport close');
        window.__dispatch('ssh_session_restored', {...data, buffered_output: '', output_sequence: 0});
    }, live);
    await answer(page, 'ssh_error', {error: 'late'});
    expect(await sessionIds(page)).toEqual(['live']);
});

test('a resume lost with the connection is offered again by the server', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    await page.evaluate(() => window.__dispatch('disconnect', 'transport close'));
    await resume(page);
    expect(await page.evaluate(() => window.__sent.length)).toBe(2);
    await answer(page, 'ssh_error', {error: 'refused'});
    expect(await sessionIds(page)).toEqual(['kept']);
});

test('a failed resume does not leave the session in use', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    await page.evaluate(target => {
        SessionManager.restoreSession({session_id: 'work', ...target, auth_type: 'key', buffered_output: '', output_sequence: 0});
    }, host);
    await answer(page, 'ssh_error', {error: 'refused'});
    expect(await sessionIds(page)).toEqual(['work', 'kept']);
    expect(await page.evaluate(() => SessionManager.getActiveSession())).toBe('work');
    await expect(page.locator('#tab-kept')).toBeVisible();
});

test('the password form gives the tmux session back when it is cancelled or fails', async ({page}) => {
    await recordConnections(page);
    await resume(page, {auth_type: 'password'});
    const modal = page.locator('#connectionModal');
    await expect(modal).toHaveClass(/show/);
    await page.locator('#cancelConnectionBtn').click();
    expect(await sessionIds(page)).toEqual(['kept']);

    await page.evaluate(() => SessionManager.requestReconnect('kept'));
    await page.locator('#passwordInput').fill('wrong');
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__sent.length)).toBe(1);
    await answer(page, 'ssh_error', {error: 'Authentication failed', code: 'auth_failed'});
    await expect(modal).toHaveClass(/show/);
    expect(await sessionIds(page)).toEqual(['kept']);

    await page.locator('#passwordInput').fill('secret');
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__sent.length)).toBe(2);
    expect(await page.evaluate(() => window.__sent.map(([, data]) => data.reconnect_tmux_name))).toEqual(['webssh_ops_1', 'webssh_ops_1']);
    await answer(page, 'ssh_connected', live);
    expect(await sessionIds(page)).toEqual(['live']);
});

test('a connection that does not resume it leaves the tmux session on offer', async ({page}) => {
    await recordConnections(page);
    await resume(page, {auth_type: 'password'});
    await page.locator('#hostInput').fill('other.example');
    await page.locator('#passwordInput').fill('secret');
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__sent.length)).toBe(1);
    await answer(page, 'ssh_connected', {...live, host: 'other.example'});
    await page.evaluate(target => window.startConnection({...target, auth_type: 'key', key_id: 'k'}, null), host);
    await answer(page, 'ssh_connected', {...live, session_id: 'second', use_tmux: false, tmux_session_name: null});
    expect((await sessionIds(page)).sort()).toEqual(['kept', 'live', 'second']);
});

test('submitting the form keeps the keyboard out of other sessions', async ({page}) => {
    await recordConnections(page);
    for (const layout of ['single', 'split', 'windows']) {
        await page.evaluate(([name, target]) => {
            if (name === 'split') SessionManager.setSplitLayout(2);
            if (name === 'windows') SessionManager.setWindowMode(true);
            SessionManager.restoreSession({session_id: `work-${name}`, ...target, auth_type: 'key', buffered_output: '', output_sequence: 0});
        }, [layout, host]);
        await resume(page, {auth_type: 'password'});
        await page.evaluate(name => SessionManager.switchSession(`work-${name}`), layout);
        await page.locator('#passwordInput').fill('secret');
        await page.locator('#passwordInput').press('Enter');
        await expect.poll(() => page.evaluate(() => Boolean(SessionManager.sessions.kept))).toBe(false);
        expect(await page.evaluate(() => Boolean(document.activeElement.closest('.xterm'))), layout).toBe(false);
        await answer(page, 'ssh_error', {error: 'unreachable'});
        expect(await page.evaluate(() => Boolean(document.activeElement.closest('.xterm'))), layout).toBe(false);
        await page.locator('#cancelConnectionBtn').click();
        await page.evaluate(() => SessionManager.closeSession('kept'));
    }
});

test('a resume that outlives its answer leaves one tab', async ({page}) => {
    await recordConnections(page);
    await resume(page);
    await answer(page, 'ssh_error', {error: 'timeout'});
    await page.evaluate(data => window.__dispatch('ssh_session_restored', {...data, buffered_output: '', output_sequence: 0}), live);
    expect(await sessionIds(page)).toEqual(['live']);
});

test('an offer that is listed again leaves the session in use alone', async ({page}) => {
    await recordConnections(page);
    await page.evaluate(([target, offer]) => {
        SessionManager.setSplitLayout(4);
        for (const id of ['first', 'work']) {
            SessionManager.restoreSession({session_id: id, ...target, auth_type: 'key', buffered_output: '', output_sequence: 0});
        }
        SessionManager.showPersistentSessionTab({...offer, session_id: 'kept'});
        SessionManager.switchSession('work');
        // Another browser resumed and detached it: the server lists it under new ids.
        for (const id of ['again', 'stale']) window.__dispatch('persistent_session_available', {...offer, session_id: id});
    }, [host, live]);
    expect(await sessionIds(page)).toEqual(['first', 'work', 'kept']);
    expect(await page.evaluate(() => SessionManager.getActiveSession())).toBe('work');
    await expect(page.locator('#terminal-work .xterm-helper-textarea')).toBeFocused();
});

test('the name of a resume lost with the connection does not go to the next session', async ({page}) => {
    await recordConnections(page);
    await page.evaluate(() => window.__dispatch('disconnect', 'transport close'));
    await resume(page);
    await page.evaluate(() => window.__dispatch('connected', {status: 'success', wire_revision: window.WebSSHSocketProtocol.WIRE_REVISION}));
    expect(await page.evaluate(() => SessionManager.pendingDisplayName)).toBe(null);
});
