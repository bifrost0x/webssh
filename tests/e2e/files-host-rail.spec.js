const {test, expect} = require('playwright/test');
const {login, openView, filePlace, panelsAtRest, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

// Files with two open SSH sessions whose folders answer like those of real hosts.
async function openFiles(page) {
    await login(page);
    await page.evaluate(() => {
        const emit = socket.emit.bind(socket);
        const answer = (event, data) => setTimeout(() => socket.listeners(event).forEach(listener => listener(data)), 20);
        window.__quick = [];
        socket.emit = (event, payload, ...rest) => {
            if (event === 'quick_connect') { window.__quick.push(payload); return socket; }
            if (!/^sftp-(session|quick):rail-/.test(payload?.source_id || '')) return emit(event, payload, ...rest);
            const base = {source_id: payload.source_id, request_id: payload.request_id};
            if (event === 'list_directory') answer('directory_listing', {...base, path: payload.remote_path, files: [{name: 'etc', is_dir: true, size: 0}]});
            if (event === 'get_home_directory') answer('home_directory', {...base, path: '/home/ops'});
            return socket;
        };
        openFileManager();
        sftpFileManager.availableSessions = ['rail-a', 'rail-b'].map(id => ({
            id, username: 'ops', host: `${id}.example`, port: 22, connected: true,
            file_source: {source_id: `sftp-session:${id}`, kind: 'sftp', label: id, endpoint: `ops@${id}.example:22`, protocol: 'SFTP',
                capabilities: ['list', 'read'], ephemeral: false, security: {host_key_verified: true}},
        }));
        sftpFileManager.refreshSources();
    });
}
const rail = page => page.locator('#shellGroups');
const hosts = page => page.locator('#toggleHostRail');

for (const width of [1180, 1600]) {
    test(`the host list stays beside one side and closes when both are in use at ${width}`, async ({page}) => {
        await page.setViewportSize({width, height: 900});
        await openFiles(page);
        await expect(rail(page)).toBeVisible();
        await filePlace(page, 'sftp-session:rail-a').click();
        await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');
        await expect(rail(page)).toBeVisible();
        await expect(filePlace(page, 'sftp-session:rail-a')).toHaveAttribute('aria-current', 'true');

        // Two sides: the list waits for the second one to be chosen.
        await page.locator('#fmLayoutSplit').click();
        await expect(rail(page)).toBeVisible();
        await expect(page.locator('#fmRightPane')).toHaveClass(/active/);
        await filePlace(page, 'sftp-session:rail-b').click();
        await expect(page.locator('#fmRightPath')).toHaveValue('/home/ops');
        await expect(rail(page)).toBeHidden();

        // It opens to choose and closes by Escape, by a click into the files and by choosing.
        await hosts(page).click();
        await expect(rail(page)).toBeVisible();
        await page.locator('#shellHostFilter').press('Escape');
        await expect(rail(page)).toBeHidden();
        await expect(hosts(page)).toBeFocused();
        await hosts(page).click();
        await panelsAtRest(page);
        await page.locator('#fmLeftList .fm-file-item').first().click();
        await expect(rail(page)).toBeHidden();
        await hosts(page).click();
        await panelsAtRest(page);
        await filePlace(page, 'sftp-session:rail-b').click();
        await expect(rail(page)).toBeHidden();
        await expect(page.locator('#fmLeftIdentity')).toContainText('rail-b');

        // Back to one side the list is there again.
        await page.locator('#fmLayoutSingle').click();
        await expect(rail(page)).toBeVisible();
    });
}

test('a list closed by hand stays closed and leaves the one of Workspaces alone', async ({page}) => {
    await page.setViewportSize({width: 1600, height: 900});
    await openFiles(page);
    const before = await page.evaluate(() => localStorage.getItem('webssh.hostRailCollapsed'));
    await hosts(page).click();
    await expect(rail(page)).toBeHidden();
    await openView(page, 'workspaces');
    await openView(page, 'files');
    await expect(rail(page)).toBeHidden();
    expect(await page.evaluate(() => [localStorage.getItem('webssh.filesRailCollapsed'), localStorage.getItem('webssh.hostRailCollapsed')])).toEqual(['true', before]);
});

test('going back to one side shows the files instead of the empty side', async ({page}) => {
    await page.setViewportSize({width: 1600, height: 900});
    await openFiles(page);
    await filePlace(page, 'sftp-session:rail-a').click();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');
    await page.locator('#fmLayoutSplit').click();
    await page.locator('#fmLayoutSingle').click();
    await expect(page.locator('#fmLeftPane')).toBeVisible();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');
});

test('a closed connection keeps its tab and folder and connects again, also after a reload', async ({page}) => {
    await page.setViewportSize({width: 1600, height: 900});
    await openFiles(page);
    const connected = id => page.evaluate(id => socket.listeners('quick_connect_success').forEach(listener => listener({
        connection_id: id, host: 'key.local', port: 22, username: 'ops', client_request_id: window.__quick.at(-1).client_request_id,
        file_source: {source_id: `sftp-quick:${id}`, kind: 'sftp', label: 'Key host', endpoint: 'key.local:22', protocol: 'SFTP',
            capabilities: ['list', 'read'], ephemeral: true, security: {}},
    })), id);
    await page.evaluate(() => sftpFileManager.openHost('key-jump-host'));
    await expect.poll(() => page.evaluate(() => window.__quick.length)).toBe(1);
    await expect(page.locator('#fmLeftTabs')).toContainText('Connecting');
    await connected('rail-q1');
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');

    await page.evaluate(() => sftpFileManager.markSourceLost('sftp-quick:rail-q1', 'Connection closed', {automatic: false}));
    await expect(page.locator('#fmLeftTabs .fm-source-tab')).toHaveCount(1);
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');
    await page.locator('#fmLeftList').getByRole('button').first().click();
    await expect.poll(() => page.evaluate(() => window.__quick.length)).toBe(2);
    await connected('rail-q2');
    await expect(page.locator('#fmLeftList .fm-file-item').filter({hasText: 'etc'})).toBeVisible();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');

    const stored = await page.evaluate(() => Object.entries(sessionStorage).filter(([key]) => key.startsWith('webssh:file-workspace:')).map(entry => entry[1]).join());
    expect(stored).toContain('/home/ops');
    expect(stored).not.toMatch(/password|passphrase|credential/i);
    await page.reload();
    await openView(page, 'files');
    await expect(page.locator('#fmLeftTabs .fm-source-tab')).toHaveCount(1);
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');
});

test('the host column of a tablet closes for two sides and comes back to choose', async ({page}) => {
    await page.setViewportSize({width: 900, height: 1180});
    await openFiles(page);
    const column = page.locator('#compactColumn');
    await expect(column).toBeVisible();
    await page.evaluate(async () => {
        const [a, b] = sftpFileManager.activeSessionSources();
        sftpFileManager.setWorkspaceLayout('split');
        await sftpFileManager.openWorkspaceSource('left', a);
        await sftpFileManager.openWorkspaceSource('right', b);
    });
    await expect(column).toBeHidden();
    await page.locator('#fmShowHosts').click();
    await expect(column).toBeVisible();
    await panelsAtRest(page);
    await page.locator('#fmRightList .fm-file-item').first().click();
    await expect(column).toBeHidden();
});

test('the host page of a phone opens the files of the host', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await openFiles(page);
    await page.locator('[data-mobile-view="hosts"]').click();
    await page.locator('#compactColumn [data-host-id="key-jump-host"] .compact-row-action').click();
    await page.locator('.compact-cta-side').click();
    await expect.poll(() => page.evaluate(() => window.__quick.length)).toBe(1);
    await expect(page.locator('#sftpFileManager')).toBeVisible();
});
