const {test, expect} = require('playwright/test');
const {login, openQuickConnect, openProfileManagement, answerConfirm, setPageTransport, reviewScreenshot} = require('./helpers');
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
        await reviewScreenshot(page, {path:test.info().outputPath(`jumps-${width}.png`),fullPage:true});
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
        expect(overflow).toBe(false);
        await row.getByRole('button', {name:'Delete', exact:true}).click();
        await answerConfirm(page);
        await expect(row).toHaveCount(0);
    });
}
test('workspace quick connect names the action and preserves normal input focus', async ({page}) => {
    // The rail of wide windows offers the connection; a laptop has it in its navigation.
    await page.setViewportSize({width: 1440, height: 900});
    await login(page);
    const shortcut = page.locator('#workspaceRecentBtn');
    await expect(shortcut).toHaveAccessibleName('Connect');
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
    await openQuickConnect(page);
    await page.locator('#connectionAdvancedSettings').evaluate(el => { el.open = true; });
    const id = await page.evaluate(() => JumpHostManager.jumpHosts[0].id);
    await page.locator('#jumpHostSelect').selectOption(id);
    await page.evaluate(() => { document.getElementById('jumpHostPasswordInput').value = 'previous-bastion-secret'; });
    await page.locator('#jumpHostSelect').selectOption('');
    await expect(page.locator('#jumpHostPasswordInput')).toHaveValue('');
});

test('managing jump hosts from the connection dialog leaves the dialog', async ({page}) => {
    await login(page);
    await openQuickConnect(page);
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

    // A jump host that signs in with a password needs its saved password
    // or one typed for the connection.
    await page.evaluate(() => JumpHostManager.setJumpHosts([...JumpHostManager.jumpHosts,
        {id: 'e2e-password-jump', name: 'E2E password jump host', host: 'pw-jump.local', port: 22, username: 'jumpuser', auth_type: 'password'}]));
    const passwordHost = {...keyHost, id: 'e2e-password-jump-host', name: 'Password jump host', jump_host_id: 'e2e-password-jump'};
    const locked = await attempt(passwordHost);
    expect(locked.readiness).toBe('password-needed');
    expect(locked.emitted).toEqual([]);
    await expect(page.locator('.notification').filter({hasText: 'Enter the password of jump host E2E password jump host.'})).toBeVisible();

    await page.route('**/api/credentials/state', route => route.fulfill({json: {enabled: true,
        profiles: [{id: 'jump:e2e-password-jump', kind: 'jump', credential_status: 'ready'}], credentials: []}}));
    await page.evaluate(() => window.sftpFileManager.loadCredentialState());
    await expect.poll(() => page.evaluate(() => window.sftpFileManager.savedPasswordReady('jump:e2e-password-jump'))).toBe(true);
    const saved = await attempt(passwordHost);
    expect(saved.readiness).toBe('saved');
    expect(saved.emitted).toHaveLength(1);
    expect(saved.emitted[0]).toMatchObject({host: 'jump-target.local', jump_host_id: 'e2e-password-jump', jump_saved_password: true});
});

// Quick SFTP to a saved host behind a jump host with password sign-in: the
// form asks for the jump host password where no saved one can be used, the
// pending attempt may ask to trust the host keys of both hops, and prompts
// of any other request id are declined without a dialog.
for (const secure of [false, true]) {
    test(`Quick SFTP asks for the jump host password and the host keys of its own attempt (${secure ? 'HTTPS' : 'HTTP'})`, async ({page}) => {
        // Plain HTTP on a LAN address: no secure context. HTTPS: the
        // server saw the page over HTTPS.
        if (secure) await setPageTransport(page, {reachedOverHttps: true});
        else await page.addInitScript(() => Object.defineProperty(window, 'isSecureContext', {value: false}));
        await login(page);
        await expect.poll(() => page.evaluate(() => JumpHostManager.loaded && ProfileManager.keysLoaded === true)).toBe(true);
        await page.evaluate(() => {
            JumpHostManager.setJumpHosts([...JumpHostManager.jumpHosts,
                {id: 'e2e-pw-jump', name: 'Bastion PW', host: 'pw-jump.local', port: 22, username: 'jumpuser', auth_type: 'password'}]);
            const keyHost = ProfileManager.profiles.find(item => item.id === 'key-jump-host');
            const profile = {...keyHost, id: 'e2e-pw-jump-host', name: 'Behind PW jump', jump_host_id: 'e2e-pw-jump'};
            const manager = window.sftpFileManager;
            manager.qcProfiles = [profile];
            const select = document.getElementById('fmQcProfile');
            select.replaceChildren(new Option(profile.name, profile.id));
            select.value = profile.id;
            document.getElementById('fmQcKeySelect').replaceChildren(new Option('key', profile.key_id));
            manager.onProfileSelect(profile.id);
            window.ModalManager.open(manager.qcModal);
            const emit = manager.socket.emit.bind(manager.socket);
            window.__quick = [];
            window.__decisions = [];
            manager.socket.emit = (event, payload, ...args) => {
                if (event === 'quick_connect') { window.__quick.push(payload); return manager.socket; }
                if (event === 'ssh_host_key_decision') { window.__decisions.push(payload); return manager.socket; }
                return emit(event, payload, ...args);
            };
        });
        const group = page.locator('#fmQcJumpGroup');
        await expect(group).toBeVisible();
        await expect(page.locator('#fmQcJumpLabel')).toHaveText('Password for jump host Bastion PW');
        if (secure) {
            await expect(page.locator('#fmQcJumpHint')).toHaveText('Used for this connection only and not stored.');
            await expect(page.locator('#fmQcJumpSave')).toBeVisible();
        } else {
            await expect(page.locator('#fmQcJumpHint')).toContainText('Saved passwords need HTTPS');
            await expect(page.locator('#fmQcJumpSave')).toBeHidden();
        }

        await page.locator('#fmQcConnectBtn').click();
        await expect(page.locator('.notification').filter({hasText: 'Enter the password of jump host Bastion PW.'})).toBeVisible();
        await expect(page.locator('#fmQcJumpPassword')).toBeFocused();
        expect(await page.evaluate(() => window.__quick.length)).toBe(0);

        await page.locator('#fmQcJumpPassword').fill('typed-jump-secret');
        await page.locator('#fmQcConnectBtn').click();
        await expect.poll(() => page.evaluate(() => window.__quick.length)).toBe(1);
        const sent = await page.evaluate(() => window.__quick[0]);
        expect(sent).toMatchObject({jump_host_id: 'e2e-pw-jump', jump_password: 'typed-jump-secret'});
        expect(sent.jump_saved_password).toBeUndefined();
        expect(sent.client_request_id).toMatch(/^quick_/);

        const prompt = (id, promptId, context) => page.evaluate(({id, promptId, context}) => {
            for (const handler of window.socket.listeners('ssh_host_key')) handler({
                prompt_id: promptId, client_request_id: id, context,
                host: context === 'jump_host' ? 'pw-jump.local' : 'jump-target.local', port: 22,
                key_type: 'ssh-ed25519', fingerprint: `SHA256:${promptId}`,
            });
        }, {id, promptId, context});
        // A foreign attempt, also one that looks like Quick SFTP, is declined.
        await prompt('quick_foreign', 'foreign', 'target');
        await expect.poll(() => page.evaluate(() => window.__decisions.length)).toBe(1);
        expect(await page.evaluate(() => window.__decisions[0])).toMatchObject({prompt_id: 'foreign', accepted: false});
        await expect(page.locator('#sshHostKeyModal')).not.toHaveClass(/show/);
        // The own attempt asks for the jump host, then for the target.
        await prompt(sent.client_request_id, 'jump-key', 'jump_host');
        await expect(page.locator('#sshHostKeyModal')).toBeVisible();
        await expect(page.locator('#sshHostKeyTarget')).toContainText('pw-jump.local:22');
        await page.locator('#sshHostKeyAccept').click();
        await prompt(sent.client_request_id, 'target-key', 'target');
        await expect(page.locator('#sshHostKeyTarget')).toContainText('jump-target.local:22');
        await page.locator('#sshHostKeyAccept').click();
        await expect.poll(() => page.evaluate(() => window.__decisions.map(item => [item.prompt_id, item.accepted])))
            .toEqual([['foreign', false], ['jump-key', true], ['target-key', true]]);
        await expect(page.locator('#sshHostKeyModal')).not.toHaveClass(/show/);
        await expect(page.locator('#fmQuickConnectModal')).toBeVisible();

        // A refused forward names the jump host; afterwards the attempt is
        // over and its prompts are declined.
        await page.evaluate(id => {
            for (const handler of window.socket.listeners('quick_connect_error')) handler({
                client_request_id: id, code: 'jump_forwarding_refused', error: 'The jump host does not allow forwarding to this host.',
            });
        }, sent.client_request_id);
        await expect(page.locator('.notification').filter({hasText: 'Jump host Bastion PW does not forward connections to this host.'})).toBeVisible();
        await prompt(sent.client_request_id, 'late', 'target');
        await expect.poll(() => page.evaluate(() => window.__decisions.at(-1))).toMatchObject({prompt_id: 'late', accepted: false});
        await expect(page.locator('#sshHostKeyModal')).not.toHaveClass(/show/);

        // Over HTTPS the form leads to the jump host to save its password.
        if (secure) {
            await page.locator('#fmQcJumpSave').click();
            await expect(page.locator('#fmQuickConnectModal')).toBeHidden();
            await expect(page.locator('#jhNameInput')).toHaveValue('Bastion PW');
        }
    });
}
