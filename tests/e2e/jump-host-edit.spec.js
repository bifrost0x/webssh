const {test, expect} = require('playwright/test');
const {login, openProfileManagement, answerConfirm, setPageTransport} = require('./helpers');
async function openJumps(page) {
    await openProfileManagement(page);
    await page.locator('#profileManagementModal .connection-asset-nav [data-connection-asset="jump-hosts"]').click();
}
for (const width of [390, 1536]) {
    test(`jump host edits retain identity, references and drafts at ${width}`, async ({page}) => {
        await page.setViewportSize({width, height: 900});
        await login(page);
        await openJumps(page);
        await page.locator('#jumpResourceNew').click();
        const name = `Edit bastion ${width}`;
        await page.locator('#jhNameInput').fill(name);
        await page.locator('#jhHostInput').fill('old.example');
        await page.locator('#jhUsernameInput').fill('deploy');
        await page.locator('#jhPortInput').fill('0');
        await page.locator('#saveJumpHostBtn').click();
        expect(await page.locator('#jhPortInput').evaluate(el => el.validity.rangeUnderflow)).toBe(true);
        await page.locator('#jhPortInput').fill('22');
        await page.locator('#saveJumpHostBtn').click();
        const row = page.locator('#jumpHostsList .key-item').filter({hasText: name});
        await expect(row).toBeVisible();
        const id = await page.evaluate(name => JumpHostManager.jumpHosts.find(j => j.name === name).id, name);
        await row.getByRole('button', {name:'Edit', exact:true}).click();
        await expect(page.locator('#jhHostInput')).toHaveValue('old.example');
        await page.locator('#jhHostInput').fill('draft.example');
        await page.locator('#cancelJumpHostEdit').click();
        await answerConfirm(page, false);
        await expect(page.locator('#jhHostInput')).toHaveValue('draft.example');
        // Navigating away and returning preserves the draft rather than resetting it.
        await page.locator('#jumpHostManagementModal [data-connection-asset="keys"]').click();
        await page.locator('#keyManagementModal [data-connection-asset="jump-hosts"]').click();
        await expect(page.locator('#jhHostInput')).toHaveValue('draft.example');
        await page.locator('#jhHostInput').fill('not a hostname');
        await page.locator('#saveJumpHostBtn').click();
        await expect(page.locator('#saveJumpHostBtn')).toBeEnabled();
        await expect(page.locator('#jhHostInput')).toHaveValue('not a hostname');
        await expect(row).toContainText('old.example');
        await page.locator('#jhHostInput').fill('edited.example');
        await page.locator('#jhPortInput').fill('2222');
        await page.locator('#saveJumpHostBtn').click();
        await expect(row).toContainText('deploy@edited.example:2222');
        expect(await page.evaluate(name => JumpHostManager.jumpHosts.filter(j => j.name === name).map(j => j.id), name)).toEqual([id]);
        await page.reload();
        await openJumps(page);
        await expect(row).toContainText('edited.example:2222');
        await row.getByRole('button', {name:'Edit', exact:true}).click();
        await expect(page.locator('#jhPortInput')).toHaveValue('2222');
        await page.locator('#cancelJumpHostEdit').click();
        await expect(page.locator('#jhNameInput')).toHaveValue('');
        await page.screenshot({path:test.info().outputPath(`jumps-${width}.png`),fullPage:true});
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
        expect(overflow).toBe(false);
        await row.getByRole('button', {name:'Delete', exact:true}).click();
        await answerConfirm(page);
        await expect(row).toHaveCount(0);
    });
}
test('workspace quick connect names the action and preserves normal input focus', async ({page}) => {
    await login(page);
    const shortcut = page.locator('#workspaceRecentBtn');
    await expect(shortcut).toHaveAccessibleName('Quick Connect');
    await expect(shortcut.locator('.material-icons')).toHaveText('terminal');
    await shortcut.click();
    await expect(page.locator('#connectionModal')).toBeVisible();
    await expect(page.locator('#recentConnectionsCard summary')).not.toBeFocused();
});
test('jump host save timeout retains the draft and prevents duplicate submission', async ({page}) => {
    await login(page);
    await openJumps(page);
    await page.locator('#jumpResourceNew').click();
    await page.locator('#jhNameInput').fill('Uncertain bastion');
    await page.locator('#jhHostInput').fill('uncertain.example');
    await page.locator('#jhUsernameInput').fill('deploy');
    await page.evaluate(() => {
        window.socket.timeout = () => ({emit: (event, payload, callback) => {
            window.jumpSubmission = {event, payload};
            window.jumpCallback = callback;
        }});
    });
    await page.locator('#saveJumpHostBtn').click();
    await expect(page.locator('#saveJumpHostBtn')).toBeDisabled();
    await expect(page.locator('#jhNameInput')).toBeDisabled();
    await page.evaluate(() => window.jumpCallback(new Error('timeout')));
    await expect(page.locator('#jhNameInput')).toHaveValue('Uncertain bastion');
    await expect(page.locator('#jhNameInput')).toBeEnabled();
    await expect(page.locator('#jhSaveStatus')).toContainText('Check the saved list');
    await expect(page.locator('#saveJumpHostBtn')).toBeDisabled();
    await page.locator('#cancelJumpHostEdit').click();
    await answerConfirm(page);
    await expect(page.locator('#saveJumpHostBtn')).toBeEnabled();
});
test('editing a key-authenticated jump retains its key after refresh', async ({page}) => {
    await login(page);
    await openJumps(page);
    const row = page.locator('#jumpHostsList .key-item').filter({hasText:'E2E key jump host'});
    const before = await page.evaluate(() => JumpHostManager.jumpHosts.find(j => j.name === 'E2E key jump host'));
    await row.getByRole('button', {name:'Edit', exact:true}).click();
    await expect(page.locator('input[name="jhAuthType"][value="key"]')).toBeChecked();
    await expect(page.locator('#jhKeySelect')).toHaveValue(before.key_id);
    await page.evaluate(() => ProfileManager.loadKeys());
    await expect(page.locator('#jhKeySelect')).toHaveValue(before.key_id);
    await page.locator('#jhPortInput').fill('2223');
    await page.locator('#saveJumpHostBtn').click();
    await expect(row).toContainText(':2223');
    const after = await page.evaluate(id => JumpHostManager.getById(id), before.id);
    expect(after.key_id).toBe(before.key_id);
    expect(after.auth_type).toBe('key');
    await row.getByRole('button', {name:'Edit', exact:true}).click();
    await page.locator('#jhPortInput').fill(String(before.port));
    await page.locator('#saveJumpHostBtn').click();
    await expect(row).toContainText(`:${before.port}`);
});
test('changing the jump host clears the password for the previous bastion', async ({page}) => {
    await login(page);
    await page.locator('#workspaceRecentBtn').click();
    await page.locator('#connectionAdvancedSettings').evaluate(el => { el.open = true; });
    const id = await page.evaluate(() => JumpHostManager.jumpHosts[0].id);
    await page.locator('#jumpHostSelect').selectOption(id);
    await page.evaluate(() => { document.getElementById('jumpHostPasswordInput').value = 'previous-bastion-secret'; });
    await page.locator('#jumpHostSelect').selectOption('');
    await expect(page.locator('#jumpHostPasswordInput')).toHaveValue('');
});

test('managing jump hosts from the connection dialog leaves the dialog', async ({page}) => {
    await login(page);
    await page.locator('#workspaceRecentBtn').click();
    await expect(page.locator('#connectionModal')).toHaveClass(/\bshow\b/);
    await page.locator('#connectionAdvancedSettings').evaluate(element => { element.open = true; });
    await page.locator('#connectionModal [data-connection-asset="jump-hosts"]').click();
    await expect(page.locator('#connectionModal')).not.toHaveClass(/\bshow\b/);
    await expect(page.locator('#jumpHostManagementModal')).toBeVisible();
    await expect(page.locator('#jumpHostsList .key-item').first()).toBeVisible();
});

test('Quick SFTP connects saved hosts through their jump host', async ({page}) => {
    // The spec answers the saved-password state itself, as over HTTPS.
    await setPageTransport(page, {reachedOverHttps: true});
    await login(page);
    await expect.poll(() => page.evaluate(() => JumpHostManager.loaded && ProfileManager.keysLoaded === true)).toBe(true);
    const attempt = profile => page.evaluate(profile => {
        const manager = window.sftpFileManager;
        manager.qcProfiles = [profile];
        const source = manager.buildSourceCatalog().flatMap(group => group.items).find(item => item.profileId === profile.id);
        const select = document.getElementById('fmQcProfile');
        select.replaceChildren(new Option(profile.name, profile.id));
        select.value = profile.id;
        document.getElementById('fmQcKeySelect').replaceChildren(new Option('key', profile.key_id));
        manager.onProfileSelect(profile.id);
        const emitted = [];
        const original = manager.socket.emit;
        manager.socket.emit = (event, payload) => emitted.push({event, payload});
        try { manager.submitQuickConnect(); } finally { manager.socket.emit = original; manager.quickConnectRequestId = null; manager.gatewayQuickRequestId = null; }
        return {status: source.status, readiness: source.readiness,
            emitted: emitted.filter(item => item.event === 'quick_connect').map(item => item.payload)};
    }, profile);

    // A jump host that signs in with a key: ready, and the route is sent.
    const keyHost = await page.evaluate(() => ProfileManager.profiles.find(item => item.id === 'key-jump-host'));
    const viaKey = await attempt(keyHost);
    expect(viaKey.readiness).toBe('saved');
    expect(viaKey.emitted).toHaveLength(1);
    expect(viaKey.emitted[0]).toMatchObject({host: 'jump-target.local', username: 'keyuser', jump_host_id: keyHost.jump_host_id});
    expect(viaKey.emitted[0].jump_saved_password).toBeUndefined();

    // A jump host that signs in with a password needs its saved password.
    await page.evaluate(() => JumpHostManager.setJumpHosts([...JumpHostManager.jumpHosts,
        {id: 'e2e-password-jump', name: 'E2E password jump host', host: 'pw-jump.local', port: 22, username: 'jumpuser', auth_type: 'password'}]));
    const passwordHost = {...keyHost, id: 'e2e-password-jump-host', name: 'Password jump host', jump_host_id: 'e2e-password-jump'};
    const locked = await attempt(passwordHost);
    expect(locked.readiness).toBe('password-needed');
    expect(locked.emitted).toEqual([]);
    await expect(page.locator('.notification').filter({hasText: /jump host/})).toBeVisible();

    await page.route('**/api/credentials/state', route => route.fulfill({json: {enabled: true,
        profiles: [{id: 'jump:e2e-password-jump', kind: 'jump', credential_status: 'ready'}], credentials: []}}));
    await page.evaluate(() => window.sftpFileManager.loadCredentialState());
    await expect.poll(() => page.evaluate(() => window.sftpFileManager.savedPasswordReady('jump:e2e-password-jump'))).toBe(true);
    const saved = await attempt(passwordHost);
    expect(saved.readiness).toBe('saved');
    expect(saved.emitted).toHaveLength(1);
    expect(saved.emitted[0]).toMatchObject({host: 'jump-target.local', jump_host_id: 'e2e-password-jump', jump_saved_password: true});
});
