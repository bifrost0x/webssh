const { test, expect } = require('playwright/test');
const {
    assertNoExternalRequests,
    installKeyUploadTrap,
    installSshConnectTrap,
    keyUploadAttempts,
    launchProfile,
    login,
    openKeyManagement,
    openProfileManagement,
    observeConnectionModal,
    sshAttempts,
    answerConfirm,
    reviewScreenshot,
} = require('./helpers');

async function expectReviewDialogState(page, expected) {
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(page.locator('#hostInput')).toHaveValue(expected.host);
    await expect(page.locator('#portInput')).toHaveValue(expected.port);
    await expect(page.locator('#usernameInput')).toHaveValue(expected.username);
    await expect(page.locator('#authTypeSelect')).toHaveValue(expected.authType);
}

async function dragProfileTo(page, handle, target) {
    const dataTransfer = await page.evaluateHandle(() => new DataTransfer());
    try {
        await handle.dispatchEvent('dragstart', {dataTransfer});
        await target.dispatchEvent('dragover', {dataTransfer});
        await target.dispatchEvent('drop', {dataTransfer});
        await handle.dispatchEvent('dragend', {dataTransfer});
    } finally {
        await dataTransfer.dispose();
    }
}

async function clickProfileMenuAction(profile, action) {
    await profile.locator('.profile-action-menu > summary').click();
    await profile.locator(`.profile-action-menu [data-profile-action="${action}"]`).click();
}

async function clickCommandSetMenuAction(commandSet, action) {
    await commandSet.locator('.command-set-action-menu > summary').click();
    await commandSet.locator(`[data-command-set-action="${action}"]`).click();
}

test.beforeEach(async ({ page }) => {
    await login(page);
    await installSshConnectTrap(page);
});

test.afterEach(async ({ page }) => {
    await assertNoExternalRequests(page);
});

test('missing saved SSH key is explained before connecting and clears after replacement', async ({ page }) => {
    await launchProfile(page, 'Missing key');
    await expect(page.locator('#connectionProfileKeyResolution')).toBeVisible();
    await expect(page.locator('#connectionProfileKeyResolution')).toContainText(
        'This saved connection has no available SSH key. Select a key before connecting.'
    );
    await expect(page.locator('#keySelect')).toHaveValue('');
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);

    await page.locator('#keySelect').selectOption({ label: 'E2E usable key (Ed25519)' });
    await expect(page.locator('#connectionProfileKeyResolution')).toBeHidden();
});

test('unusable saved SSH key is explained and cannot be submitted', async ({ page }) => {
    await expect.poll(() => page.evaluate(() => window.ProfileManager.keysLoaded)).toBe(true);
    await page.evaluate(() => {
        const profile = window.ProfileManager.profiles.find(item => item.name === 'Usable key');
        const key = window.ProfileManager.keys.find(item => item.id === profile.key_id);
        window.ProfileManager.setKeys([
            {...key, usable: false},
            {...key, id: 'replacement-key', name: 'Replacement key', usable: true},
        ]);
    });

    await launchProfile(page, 'Usable key');
    await expect(page.locator('#keySelect')).not.toHaveValue('');
    await expect(page.locator('#connectionProfileKeyResolution')).toBeVisible();

    await page.locator('#connectBtn').click();
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
    await expect(page.locator('#connectionProfileKeyResolution')).toBeVisible();

    await page.locator('#keySelect').selectOption('replacement-key');
    await expect(page.locator('#connectionProfileKeyResolution')).toBeHidden();
    await page.locator('#connectBtn').click();
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
});

test('legacy key profile clears a previously selected SSH key', async ({ page }) => {
    await page.evaluate(() => {
        const usable = window.ProfileManager.profiles.find(profile => profile.name === 'Usable key');
        window.ProfileManager.setProfiles([
            ...window.ProfileManager.profiles,
            { ...usable, id: 'legacy-keyless', name: 'Legacy keyless', key_id: null },
        ]);
    });

    await page.locator('#newTabBtn').click();
    await page.locator('#authTypeSelect').selectOption('key');
    await page.locator('#keySelect').selectOption({ label: 'E2E usable key (Ed25519)' });
    await page.locator('#cancelConnectionBtn').click();

    await launchProfile(page, 'Legacy keyless');
    await expect(page.locator('#keySelect')).toHaveValue('');
    await expect(page.locator('#connectionProfileKeyResolution')).toBeVisible();
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
});

test('saved host and command set controls include their names', async ({ page }) => {
    await openProfileManagement(page);
    const host = page.locator('.profile-management-item')
        .filter({ has: page.locator('.profile-inspect-button', { hasText: /^Usable key$/ }) });
    await expect(host.locator('[data-profile-action="connect"]')).toHaveAccessibleName(
        'Connect Usable key'
    );
    await expect(host.locator('.profile-action-menu > summary')).toHaveAccessibleName(
        'Actions Usable key'
    );

    await page.locator('#commandLibraryBtn').click();
    await page.locator('#commandSetsTab').click();
    const commandSet = page.locator('.command-set-management-item').filter({
        hasText: 'Guarded profile set',
    });
    await expect(commandSet.locator('.command-set-action-menu > summary')).toHaveAccessibleName(
        'Actions Guarded profile set'
    );
});

test('command palette launches a safe key host through the central launcher', async ({ page }) => {
    await page.keyboard.press('Control+k');
    await expect(page.locator('#commandPaletteModal')).toHaveClass(/show/);
    await page.locator('#commandPaletteInput').fill('Usable key');
    const result = page.locator('.palette-item[data-palette-kind="profile"]');
    await expect(result).toHaveCount(1);
    await expect(result).toContainText('keyuser@key.local:22');

    await page.locator('#commandPaletteInput').press('Enter');

    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
    expect((await sshAttempts(page))[0].payload).toMatchObject({
        host: 'key.local',
        username: 'keyuser',
        auth_type: 'key',
    });
    await expect(page.locator('#commandPaletteModal')).not.toHaveClass(/show/);
});

test('command palette keeps password hosts on the existing review path', async ({ page }) => {
    await page.keyboard.press('Control+k');
    await page.locator('#commandPaletteInput').fill('Password review');
    await page.locator('#commandPaletteInput').press('Enter');

    await expectReviewDialogState(page, {
        host: 'password.local',
        port: '22',
        username: 'passworduser',
        authType: 'password',
    });
    await expect(page.locator('#passwordInput')).toBeFocused();
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
});

test('command palette refreshes late hosts and renders hostile names literally', async ({ page }) => {
    await page.keyboard.press('Control+k');
    await page.locator('#commandPaletteInput').fill('Late palette');
    await expect(page.locator('.palette-empty')).toBeVisible();

    await page.evaluate(() => {
        window.__paletteXss = 0;
        window.ProfileManager.setProfiles([
            ...window.ProfileManager.profiles,
            {
                id: 'late-host',
                name: '<img src=x onerror=window.__paletteXss=1> Late palette',
                host: 'late.local',
                port: 22,
                username: 'literal',
                group: 'Testing',
                favorite: false,
                auth_type: 'password',
                key_id: null,
                startup_mode: 'none',
            },
        ]);
    });

    const result = page.locator(
        '.palette-item[data-palette-kind="profile"][data-palette-id="late-host"]',
    );
    await expect(result).toContainText('<img src=x onerror=window.__paletteXss=1>');
    await expect(result.locator('img')).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => window.__paletteXss)).toBe(0);
});

test('command palette switches only a session in the current registry', async ({ page }) => {
    await page.evaluate(() => {
        SessionManager.sessions['palette-session'] = {
            id: 'palette-session',
            displayName: 'Palette live shell',
            host: 'session.local',
            port: 2202,
            username: 'operator',
            connected: true,
            keyId: 'must-not-render',
            authType: 'key',
        };
        window.__paletteSessionSwitches = [];
        SessionManager.switchSession = sessionId => {
            window.__paletteSessionSwitches.push(sessionId);
        };
    });

    await page.keyboard.press('Control+k');
    await page.locator('#commandPaletteInput').fill('Palette live shell');
    const result = page.locator('.palette-item[data-palette-kind="session"]');
    await expect(result).toContainText('operator@session.local:2202');
    await expect(result).not.toContainText('must-not-render');
    await page.locator('#commandPaletteInput').press('Enter');

    await expect.poll(() => page.evaluate(
        () => window.__paletteSessionSwitches,
    )).toEqual(['palette-session']);
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
});

test('creates, edits, and deletes a profile through the management UI', async ({ page }) => {
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    await page.locator('#profileEditorName').fill('Browser CRUD');
    await page.locator('#profileEditorHost').fill('crud.local');
    await page.locator('#profileEditorPort').fill('2222');
    await page.locator('#profileEditorUsername').fill('tester');
    await page.locator('#profileEditorForm button[type="submit"]').first().click();

    const created = page.locator('.profile-management-item').filter({ hasText: 'Browser CRUD' });
    await expect(created).toContainText('tester@crud.local:2222');
    await clickProfileMenuAction(created, 'edit');
    await page.locator('#profileEditorName').fill('Browser CRUD edited');
    await page.locator('#profileEditorHost').fill('edited.local');
    await page.locator('#profileEditorForm button[type="submit"]').first().click();

    const edited = page.locator('.profile-management-item').filter({
        hasText: 'Browser CRUD edited',
    });
    await expect(edited).toContainText('tester@edited.local:2222');
    await clickProfileMenuAction(edited, 'delete');
    await answerConfirm(page);
    await expect(edited).toHaveCount(0);
});

test('searches grouped hosts and updates favorites without duplicates', async ({ page }) => {
    const launcher = page.locator('.profile-launcher').first();
    await expect(launcher.locator('.profile-launcher-section-title').first()).toHaveText(
        'Favorites',
    );
    await expect(launcher.locator('.profile-launcher-name', { hasText: 'Usable key' })).toHaveCount(1);
    await expect(launcher.locator('.profile-launcher-favorite')).toHaveCount(1);

    await launcher.locator('.profile-launcher-search').fill('passworduser');
    await expect(launcher.locator('.profile-launcher-card')).toHaveCount(1);
    await expect(launcher.locator('.profile-launcher-section-title')).toHaveText(
        'Customer systems',
    );

    await openProfileManagement(page);
    await page.locator('#profileSearchInput').fill('');
    const customerSystemsToggle = page.locator(
        '[data-profile-group-toggle="group:customer systems"]',
    );
    await customerSystemsToggle.click();
    await expect(customerSystemsToggle).toHaveAttribute('aria-expanded', 'false');
    await expect(customerSystemsToggle.locator('xpath=../..').locator(
        '.profile-management-section-items',
    )).toBeHidden();
    await page.locator('#profileSearchInput').fill('passworduser');
    await expect(customerSystemsToggle).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('.profile-management-item').filter({
        hasText: 'Password review',
    })).toBeVisible();
    await page.locator('#profileSearchInput').fill('key.local');
    const usable = page.locator('.profile-management-item').filter({
        hasText: 'Usable key',
    });
    await expect(usable).toHaveCount(1);
    await expect(usable).toContainText('Production');
    const favorite = usable.locator('[data-profile-action="favorite"]');
    await expect(favorite).toHaveAttribute('aria-pressed', 'true');
    await favorite.click();
    await expect(favorite).toHaveAttribute('aria-pressed', 'false');
    await favorite.click();
    await expect(favorite).toHaveAttribute('aria-pressed', 'true');
});

test('focuses host search and collapses every saved connection section', async ({ page }) => {
    await openProfileManagement(page);
    const search = page.locator('#profileSearchInput');
    const collapseAll = page.locator('#collapseAllProfilesBtn');
    const toggles = page.locator('[data-profile-group-toggle]');

    await expect(search).toBeFocused();
    await expect(collapseAll).toBeEnabled();
    await page.locator('.management-toolbar-menu').filter({has:collapseAll}).locator('summary').click();
    await collapseAll.click();
    await expect(toggles).not.toHaveCount(0);
    await expect.poll(() => toggles.evaluateAll(elements => (
        elements.every(element => element.getAttribute('aria-expanded') === 'false')
    ))).toBe(true);
    await expect(collapseAll).toBeDisabled();

    await search.fill('passworduser');
    await expect(collapseAll).toBeDisabled();
    await expect(toggles).toHaveCount(1);
    await expect(toggles).toHaveAttribute('aria-expanded', 'true');

    await search.fill('');
    await expect(toggles.first()).toHaveAttribute('aria-expanded', 'false');
});

test('reorders hosts precisely, persists launcher order, and confirms group removal', async ({ page }) => {
    await openProfileManagement(page);

    const operations = page.locator('.profile-management-section').filter({
        has: page.locator('[data-profile-group-toggle="group:operations"]'),
    });
    const operationNames = operations.locator('.profile-management-info .profile-inspect-button');
    await expect(operationNames).toHaveText(['Ops first', 'Ops second']);
    const firstOperationsHandle = operations.locator('.profile-management-item').filter({
        hasText: 'Ops first',
    }).locator('[data-profile-drag-handle]');
    await dragProfileTo(
        page,
        firstOperationsHandle,
        operations.locator('.profile-drop-slot[data-profile-drop-index="2"]'),
    );
    await expect(operationNames).toHaveText(['Ops second', 'Ops first']);

    await page.locator('#workspaceNavBtn').click();
    const launcherOperations = page.locator('.profile-launcher-section').filter({
        has: page.locator('.profile-launcher-section-title', {hasText: 'Operations'}),
    });
    await expect(launcherOperations.locator('.profile-launcher-card')).toHaveCount(2);
    await expect(launcherOperations.locator('.profile-launcher-card').nth(0)).toHaveAccessibleName(/^Ops second,/);
    await expect(launcherOperations.locator('.profile-launcher-card').nth(1)).toHaveAccessibleName(/^Ops first,/);

    await page.reload();
    await expect.poll(() => page.evaluate(() => (
        window.ProfileManager?.profilesLoaded === true
    ))).toBe(true);
    await openProfileManagement(page);
    const persistedOperations = page.locator('.profile-management-section').filter({
        has: page.locator('[data-profile-group-toggle="group:operations"]'),
    });
    await expect(
        persistedOperations.locator('.profile-management-info .profile-inspect-button'),
    ).toHaveText(['Ops second', 'Ops first']);

    await page.locator('#profileSearchInput').fill('Ops');
    await expect(page.locator('.profile-sort-notice')).toBeVisible();
    await expect(page.locator('.profile-drop-slot')).toHaveCount(0);
    await expect(page.locator('[data-profile-drag-handle]').first()).toBeDisabled();
    await page.locator('#profileSearchInput').fill('');

    const databases = page.locator('.profile-management-section').filter({
        has: page.locator('[data-profile-group-toggle="group:databases"]'),
    });
    const applications = page.locator('.profile-management-section').filter({
        has: page.locator('[data-profile-group-toggle="group:applications"]'),
    });
    const soloHandle = databases.locator('.profile-management-item').filter({
        hasText: 'Solo database',
    }).locator('[data-profile-drag-handle]');
    const dragSoloAfterApplication = async () => {
        const targetSlot = applications.locator('.profile-drop-slot[data-profile-drop-index="1"]');
        await dragProfileTo(page, soloHandle, targetSlot);
    };

    await dragSoloAfterApplication();
    await expect(page.locator('#profileMoveConfirmationModal')).toHaveClass(/show/);
    await expect(page.locator('#profileMoveProfileName')).toHaveText('Solo database');
    await expect(page.locator('#profileMoveSourceGroup')).toHaveText('Databases');
    await page.locator('#cancelProfileMoveBtn').click();
    await expect(page.locator('#profileMoveConfirmationModal')).not.toHaveClass(/show/);
    await expect(databases).toHaveCount(1);

    await dragSoloAfterApplication();
    await page.locator('#confirmProfileMoveBtn').click();
    await expect(page.locator('#profileMoveConfirmationModal')).not.toHaveClass(/show/);
    await expect(page.locator('[data-profile-group-toggle="group:databases"]')).toHaveCount(0);
    await expect(applications.locator('.profile-management-info .profile-inspect-button')).toHaveText([
        'Application target',
        'Solo database',
    ]);
});

test('only auto-connects profiles whose credentials and references are currently safe', async ({ page }) => {
    for (const name of [
        'Password review',
        'Usable key',
        'Missing key',
        'Missing jump host',
        'Authorized Tailscale',
    ]) {
        await expect(page.locator('.profile-launcher-name', { hasText: name })).toHaveCount(1);
    }

    await launchProfile(page, 'Password review');
    await expectReviewDialogState(page, {
        host: 'password.local',
        port: '22',
        username: 'passworduser',
        authType: 'password',
    });
    await expect(page.locator('#passwordInput')).toBeFocused();
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
    await page.locator('#cancelConnectionBtn').click();

    await observeConnectionModal(page);
    await launchProfile(page, 'Usable key');
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
    await expect.poll(() => page.evaluate(
        () => window.__connectionModalShows,
    )).toBe(0);
    expect((await sshAttempts(page))[0].payload).toMatchObject({
        host: 'key.local',
        username: 'keyuser',
        auth_type: 'key',
    });

    await expect(page.locator(
        '.profile-launcher-card[data-profile-id="missing-key"]',
    )).toHaveAccessibleName(/ · Review$/);
    await launchProfile(page, 'Missing key');
    await expectReviewDialogState(page, {
        host: 'missing-key.local',
        port: '22',
        username: 'keyuser',
        authType: 'key',
    });
    await expect(page.locator('#keyGroup')).not.toHaveClass(/hidden/);
    await expect(page.locator('#keySelect')).toHaveValue('');
    await expect(page.locator('#keySelect option[value="missing-key"]')).toHaveCount(0);
    await expect(page.locator('#connectBtn')).toBeFocused();
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
    await page.locator('#cancelConnectionBtn').click();

    await expect(page.locator(
        '.profile-launcher-card[data-profile-id="missing-jump-host"]',
    )).toHaveAccessibleName(/ · Review$/);
    await launchProfile(page, 'Missing jump host');
    await expectReviewDialogState(page, {
        host: 'missing-jump.local',
        port: '22',
        username: 'keyuser',
        authType: 'key',
    });
    await expect(page.locator('#connectionAdvancedSettings')).toHaveJSProperty('open', true);
    await expect(page.locator('#keySelect option:checked')).toContainText('E2E usable key');
    await expect(page.locator('#jumpHostSelect')).toHaveValue('');
    await expect(page.locator(
        '#jumpHostSelect option[value="missing-jump-host"]',
    )).toHaveCount(0);
    await expect(page.locator('#connectBtn')).toBeFocused();
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
    await page.locator('#cancelConnectionBtn').click();

    await page.evaluate(() => {
        window.__connectionModalShows = 0;
    });
    await launchProfile(page, 'Authorized Tailscale');
    await expect.poll(() => sshAttempts(page)).toHaveLength(2);
    await expect.poll(() => page.evaluate(
        () => window.__connectionModalShows,
    )).toBe(0);
    expect((await sshAttempts(page))[1].payload).toMatchObject({
        host: 'tail-node',
        username: 'root',
        auth_type: 'tailscale',
    });
});

test('an unauthorized Tailscale profile opens for review without an SSH attempt', async ({ page }) => {
    await page.context().clearCookies();
    await login(page, 'e2e_user');
    await installSshConnectTrap(page);

    await expect(page.locator(
        '.profile-launcher-card[data-profile-id="unauthorized-tailscale"]',
    )).toHaveAccessibleName(/ · Review$/);
    await launchProfile(page, 'Unauthorized Tailscale');
    await expectReviewDialogState(page, {
        host: 'tail-node',
        port: '22',
        username: 'root',
        authType: '',
    });
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
    await expect(page.locator('#authTypeSelect option[value="tailscale"]')).toHaveCount(0);
    await expect(page.locator('#passwordGroup')).toHaveClass(/hidden/);
    await expect(page.locator('#keyGroup')).toHaveClass(/hidden/);
    await expect(page.locator('#connectBtn')).toBeFocused();
});

test('key jump hosts and management actions launch directly without Quick Connect', async ({ page }) => {
    await observeConnectionModal(page);
    await launchProfile(page, 'Key jump host');
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
    await expect.poll(() => page.evaluate(() => window.__connectionModalShows)).toBe(0);
    expect((await sshAttempts(page))[0].payload).toMatchObject({
        host: 'jump-target.local',
        auth_type: 'key',
        proxy_jump: {
            host: 'jump.local',
            username: 'jumpuser',
            auth_type: 'key',
        },
    });

    await expect(page.locator('.profile-launcher-name', { hasText: 'Usable key' })).toBeVisible();
    await openProfileManagement(page);
    const usable = page.locator('.profile-management-item').filter({ has: page.locator('.profile-inspect-button', { hasText: 'Usable key' }) });
    await usable.locator('[data-profile-action="connect"]').click();
    await expect.poll(() => sshAttempts(page)).toHaveLength(2);
    await expect(page.locator('#profileManagementModal')).not.toHaveClass(/show/);
    await expect.poll(() => page.evaluate(() => window.__connectionModalShows)).toBe(0);
    await expect(page.locator('.notification-error').last()).toContainText(
        'E2E intercepted local SSH connect',
    );
    await expect(page.locator('.profile-launcher-name', { hasText: 'Usable key' })).toBeVisible();
});

test('inline key upload preserves the saved connection draft and focuses the new key', async ({ page }) => {
    await installKeyUploadTrap(page);
    await openProfileManagement(page);
    const usable = page.locator('.profile-management-item').filter({ has: page.locator('.profile-inspect-button', { hasText: 'Usable key' }) });
    await clickProfileMenuAction(usable, 'edit');
    await page.locator('#profileEditorName').fill('Unsaved browser draft');
    await page.locator('#profileEditorHost').fill('draft.local');
    await page.locator('#profileEditorPort').fill('2202');
    await page.locator('#profileEditorUsername').fill('draftuser');
    await page.locator('#profileEditorAddKeyBtn').click();
    await page.locator('#profileEditorNewKeyName').fill('Inline browser key');
    await page.locator('#profileEditorNewKeyContent').fill('E2E private key text never sent');
    await page.locator('#profileEditorUploadKeyBtn').click();

    await expect.poll(() => keyUploadAttempts(page)).toHaveLength(1);
    expect((await keyUploadAttempts(page))[0]).toEqual({
        name: 'Inline browser key',
        key_content: 'E2E private key text never sent',
    });
    await expect(page.locator('#profileEditorName')).toHaveValue('Unsaved browser draft');
    await expect(page.locator('#profileEditorHost')).toHaveValue('draft.local');
    await expect(page.locator('#profileEditorPort')).toHaveValue('2202');
    await expect(page.locator('#profileEditorUsername')).toHaveValue('draftuser');
    await expect(page.locator('#profileEditorKeySelect')).toHaveValue('e2e-inline-key');
    await expect(page.locator('#profileEditorKeySelect')).toBeFocused();
    await expect(page.locator('#profileEditorNewKeyName')).toHaveValue('');
    await expect(page.locator('#profileEditorNewKeyContent')).toHaveValue('');
    await expect(page.locator('#profileEditorAddKeyPanel')).toHaveClass(/hidden/);
});

test('SSH key rename supports click, Enter, cancel, and Escape', async ({ page }) => {
    await openKeyManagement(page);
    const keyList = page.locator('#keysList');
    let keyItem = keyList.locator('.key-item').filter({ hasText: 'E2E usable key' });
    await expect(keyItem).toHaveCount(1);
    const keyId = await keyItem.locator('[data-key-id]').first().getAttribute('data-key-id');
    const stableKeyItem = () => keyList.locator('.key-item').filter({
        has: page.locator(`[data-key-id="${keyId}"]`),
    });

    await keyItem.locator('[data-key-action="rename"]').click();
    keyItem = stableKeyItem();
    await keyItem.locator('.key-rename-input').fill('Cancelled rename');
    await keyItem.locator('[data-key-action="cancel-rename"]').click();
    await expect(keyList).toContainText('E2E usable key');
    await expect(keyList).not.toContainText('Cancelled rename');

    keyItem = stableKeyItem();
    await keyItem.locator('[data-key-action="rename"]').click();
    await keyItem.locator('.key-rename-input').fill('Escaped rename');
    await page.keyboard.press('Escape');
    await expect(keyList).toContainText('E2E usable key');
    await expect(keyList).not.toContainText('Escaped rename');

    await page.evaluate(() => {
        const originalEmit = window.socket.emit.bind(window.socket);
        window.__keyRenameOriginalEmit = originalEmit;
        window.socket.emit = function wrappedEmit(event, ...args) {
            if (event !== 'rename_key') return originalEmit(event, ...args);
            const acknowledgement = typeof args.at(-1) === 'function'
                ? args.at(-1)
                : null;
            queueMicrotask(() => acknowledgement?.({
                success: false,
                error: 'E2E intercepted key rename',
            }));
            return window.socket;
        };
    });
    keyItem = stableKeyItem();
    await keyItem.locator('[data-key-action="rename"]').click();
    await keyItem.locator('.key-rename-input').fill('Preserved failed rename');
    await keyItem.locator('[data-key-action="save-rename"]').click();
    await expect(keyItem.locator('.key-rename-input')).toHaveValue(
        'Preserved failed rename',
    );
    await expect(keyItem.locator('.key-rename-input')).toBeFocused();
    await expect(keyItem.locator('[data-key-action="save-rename"]')).toBeEnabled();
    await page.evaluate(() => {
        window.socket.emit = window.__keyRenameOriginalEmit;
        delete window.__keyRenameOriginalEmit;
    });
    await keyItem.locator('[data-key-action="cancel-rename"]').click();

    keyItem = stableKeyItem();
    await keyItem.locator('[data-key-action="rename"]').click();
    await keyItem.locator('.key-rename-input').fill('Renamed E2E key');
    await page.keyboard.press('Enter');
    await expect(keyList).toContainText('Renamed E2E key');

    keyItem = stableKeyItem();
    await keyItem.locator('[data-key-action="rename"]').click();
    await keyItem.locator('.key-rename-input').fill('E2E usable key');
    await keyItem.locator('[data-key-action="save-rename"]').click();
    await expect(keyList).toContainText('E2E usable key');
});

test('SSH key replacement warns and preserves a failed draft', async ({ page }) => {
    await openKeyManagement(page);
    const keyList = page.locator('#keysList');
    let keyItem = keyList.locator('.key-item').filter({ hasText: 'E2E usable key' });
    await keyItem.locator('[data-key-action="replace"]').click();
    keyItem = keyList.locator('.key-item').filter({ hasText: 'E2E usable key' });

    await expect(keyItem.locator('.key-replace-warning')).toBeVisible();
    await expect(keyItem.locator('.key-replace-warning')).toContainText(
        'public key',
    );
    await page.evaluate(() => {
        const originalEmit = window.socket.emit.bind(window.socket);
        window.__keyReplaceOriginalEmit = originalEmit;
        window.socket.emit = function wrappedEmit(event, ...args) {
            if (event !== 'replace_key') return originalEmit(event, ...args);
            const acknowledgement = typeof args.at(-1) === 'function'
                ? args.at(-1)
                : null;
            queueMicrotask(() => acknowledgement?.({
                success: false,
                error: 'E2E intercepted key replacement',
            }));
            return window.socket;
        };
    });
    await keyItem.locator('.key-replace-input').fill('Preserved replacement draft');
    await keyItem.locator('[data-key-action="confirm-replace"]').click();
    await expect(keyItem.locator('.key-replace-input')).toHaveValue(
        'Preserved replacement draft',
    );
    await expect(keyItem.locator('[data-key-action="confirm-replace"]')).toBeEnabled();
    await page.evaluate(() => {
        window.socket.emit = window.__keyReplaceOriginalEmit;
        delete window.__keyReplaceOriginalEmit;
    });
    await keyItem.locator('[data-key-action="cancel-replace"]').click();
    await expect(keyItem.locator('.key-replace-input')).toHaveCount(0);
});

test('referenced commands and command sets cannot be deleted', async ({ page }) => {
    await page.locator('#commandLibraryBtn').click();
    await page.locator('#commandSetsTab').click();
    await expect(page.locator('#commandWorkspaceModal')).toHaveClass(/show/);

    const guardedSet = page.locator('.command-set-management-item').filter({
        hasText: 'Guarded profile set',
    });
    await expect(guardedSet).toHaveCount(1);
    await clickCommandSetMenuAction(guardedSet, 'delete');
    await expect(page.locator('.confirm-dialog')).toBeVisible();
    await page.locator('.confirm-dialog .btn-danger').click();
    await expect(page.locator('.notification-error').last()).toContainText(
        /Still used by: .+\. Remove it there first\./,
    );
    await expect(guardedSet).toHaveCount(1);

    await page.locator('#commandLibraryTab').click();
    await page.locator('#commandSearchInput').fill('Guarded direct command');
    const guardedCommand = page.locator('.command-row').filter({
        hasText: 'Guarded direct command',
    });
    await expect(guardedCommand).toHaveCount(1);
    await guardedCommand.locator('.command-row-menu > summary').click();
    await guardedCommand.locator('.cmd-delete').click();
    await expect(page.locator('.confirm-dialog')).toBeVisible();
    await page.locator('.confirm-dialog .btn-danger').click();
    await expect(page.locator('.notification-error').last()).toContainText(
        /Still used by: .+\. Remove it there first\./,
    );
    await expect(guardedCommand).toHaveCount(1);
});

test('the Hosts workspace contains scroll and exits only through top-level navigation', async ({ page }) => {
    const trigger = page.locator('#manageProfilesBtn');
    await trigger.focus();
    await trigger.click();
    const modal = page.locator('#profileManagementModal');
    await expect(modal).toHaveClass(/show/);
    await expect(page.locator('#profileSearchInput')).toBeFocused();

    const scrollState = await modal.evaluate(element => {
        const content = element.querySelector('.modal-content');
        const body = element.querySelector('.modal-body');
        const managementView = element.querySelector('#profileManagementView:not(.hidden)');
        const scrollRegion = element.querySelector('.profile-management-list');
        const toolbar = element.querySelector('.profile-management-toolbar');
        const toolbarTopBeforeScroll = toolbar.getBoundingClientRect().top;
        scrollRegion.scrollTop = scrollRegion.scrollHeight;
        // The resource navigation replaces the redundant full-page modal header.
        const header = element.querySelector('.connection-asset-nav');
        return {
            contentOverflow: getComputedStyle(content).overflow,
            bodyOverflowY: getComputedStyle(body).overflowY,
            managementOverflow: getComputedStyle(managementView).overflow,
            scrollRegionOverflowY: getComputedStyle(scrollRegion).overflowY,
            scrolls: scrollRegion.scrollHeight > scrollRegion.clientHeight,
            toolbarTopBeforeScroll,
            toolbarTopAfterScroll: toolbar.getBoundingClientRect().top,
            headerTop: header.getBoundingClientRect().top,
            contentTop: content.getBoundingClientRect().top,
        };
    });
    expect(scrollState).toMatchObject({
        contentOverflow: 'hidden',
        bodyOverflowY: 'hidden',
        managementOverflow: 'hidden',
        scrollRegionOverflowY: 'auto',
        scrolls: true,
    });
    expect(scrollState.toolbarTopAfterScroll).toBe(scrollState.toolbarTopBeforeScroll);
    expect(scrollState.headerTop).toBeGreaterThanOrEqual(scrollState.contentTop);

    await page.keyboard.press('Escape');
    await expect(modal).toHaveClass(/show/);
    await expect(trigger).toHaveAttribute('aria-current', 'page');

    await modal.click({ position: { x: 4, y: 4 } });
    await expect(modal).toHaveClass(/show/);
    await page.locator('#workspaceNavBtn').click();
    await expect(modal).not.toHaveClass(/show/);
    await expect(page.locator('#workspaceNavBtn')).toBeFocused();
});

test('the profile launcher remains contained and readable at 375px', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 });
    const card = page.locator('.profile-launcher-card').filter({
        has: page.locator('.profile-launcher-name', { hasText: 'Post command custom' }),
    });
    await expect(card).toBeVisible();

    const layout = await card.evaluate(element => {
        const name = element.querySelector('.profile-launcher-name').getBoundingClientRect();
        const endpoint = element.querySelector('.profile-launcher-endpoint').getBoundingClientRect();
        const bounds = element.getBoundingClientRect();
        return {
            documentWidth: document.documentElement.scrollWidth,
            viewportWidth: window.innerWidth,
            nameContained: name.left >= bounds.left && name.right <= bounds.right,
            endpointContained: endpoint.left >= bounds.left && endpoint.right <= bounds.right,
            endpointBelowName: endpoint.top >= name.bottom,
        };
    });
    expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.nameContained).toBe(true);
    expect(layout.endpointContained).toBe(true);
    expect(layout.endpointBelowName).toBe(true);
});

test('inline key upload and rename actions stay touchable at 375px', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: 375, height: 812 });
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    await page.locator('#profileEditorAuthType').selectOption('key');
    await page.locator('#profileEditorAddKeyBtn').click();

    const inlineLayout = await page.locator('#profileEditorAddKeyPanel').evaluate(panel => {
        const panelBounds = panel.getBoundingClientRect();
        const modalBounds = panel.closest('.modal-content').getBoundingClientRect();
        const actions = [...panel.querySelectorAll('.profile-inline-key-actions .btn')];
        return {
            contained: panelBounds.left >= modalBounds.left
                && panelBounds.right <= modalBounds.right,
            actionHeights: actions.map(action => action.getBoundingClientRect().height),
            documentWidth: document.documentElement.scrollWidth,
            viewportWidth: window.innerWidth,
        };
    });
    expect(inlineLayout.contained).toBe(true);
    expect(inlineLayout.actionHeights.every(height => height >= 44)).toBe(true);
    expect(inlineLayout.documentWidth).toBeLessThanOrEqual(inlineLayout.viewportWidth);
    await page.locator('#profileEditorUploadKeyBtn').scrollIntoViewIfNeeded();
    await expect(page.locator('#profileEditorUploadKeyBtn')).toBeInViewport();
    await reviewScreenshot(page, {path:testInfo.outputPath('inline-key-mobile.png'),animations:'disabled'});

    await page.locator('#mobileMoreBtn').click();
    await page.locator('#workspaceNavBtn').click();
    await openKeyManagement(page);
    let keyItem = page.locator('#keysList .key-item').filter({ hasText: 'E2E usable key' });
    const keyId = await keyItem.locator('[data-key-id]').first().getAttribute('data-key-id');
    await keyItem.locator('[data-key-action="rename"]').click();
    keyItem = page.locator('#keysList .key-item').filter({
        has: page.locator(`[data-key-id="${keyId}"]`),
    });
    const measureRenameLayout = () => keyItem.evaluate(item => {
        const bounds = item.getBoundingClientRect();
        const actions = [...item.querySelectorAll('.key-item-actions .btn')];
        return {
            contained: actions.every(action => {
                const actionBounds = action.getBoundingClientRect();
                return actionBounds.left >= bounds.left && actionBounds.right <= bounds.right;
            }),
            actionHeights: actions.map(action => action.getBoundingClientRect().height),
        };
    });
    await expect.poll(async () => {
        const layout = await measureRenameLayout();
        return layout.contained && layout.actionHeights.every(height => height >= 44);
    }).toBe(true);
});

test('launcher preserves active search through background key and profile refreshes', async ({ page }) => {
    const pane = page.locator('.terminal-pane[data-pane-index="0"]');
    const search = pane.locator('.profile-launcher-search');
    await search.fill('passworduser');
    await expect(pane.locator('.profile-launcher-card')).toHaveCount(1);
    for (const update of ['keys', 'profiles']) {
        await page.evaluate(kind => {
            if (kind === 'keys') window.ProfileManager.setKeys(window.ProfileManager.keys);
            else window.ProfileManager.setProfiles(window.ProfileManager.profiles);
        }, update);
        await expect(search).toHaveValue('passworduser');
        await expect(search).toBeFocused();
        await expect(pane.locator('.profile-launcher-card')).toHaveCount(1);
        await expect(pane.locator('.profile-launcher-card')).toContainText('passworduser');
    }
    await page.evaluate(() => SessionManager.renderPane(0));
    await expect(search).toHaveValue('');
});

for (const width of [360, 733, 1440, 3043]) {
    test(`empty workspace groups connection guidance centrally at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 662});
        await expect.poll(() => page.evaluate(() => window.ProfileManager.profilesLoaded)).toBe(true);
        await page.evaluate(() => window.ProfileManager.setProfiles([]));
        const launcher = page.locator('.profile-launcher').first();
        const action = launcher.locator('.profile-launcher-new');
        await expect(launcher.locator('.profile-launcher-sections')).toHaveCount(0);
        await expect(launcher.locator('.pane-empty-icon')).toBeVisible();
        await expect(action).toBeInViewport({ratio: 1});
        const geometry = await launcher.evaluate(element => {
            const pane = element.getBoundingClientRect();
            const parts = ['.pane-empty-icon', '.profile-launcher-title', '.profile-launcher-hint', '.profile-launcher-new']
                .map(selector => element.querySelector(selector).getBoundingClientRect());
            return {
                horizontalOffsets: parts.map(part => Math.abs((part.left + part.right - pane.left - pane.right) / 2)),
                verticalOffset: Math.abs((parts[0].top + parts[3].bottom - pane.top - pane.bottom) / 2),
                contentHeight: parts[3].bottom - parts[0].top,
                overflow: element.scrollWidth - element.clientWidth,
            };
        });
        geometry.horizontalOffsets.forEach(offset => expect(offset).toBeLessThanOrEqual(1));
        expect(geometry.verticalOffset).toBeLessThanOrEqual(1);
        expect(geometry.contentHeight).toBeLessThan(260);
        expect(geometry.overflow).toBeLessThanOrEqual(1);
        await action.click();
        await expect(page.locator('#connectionModal')).toHaveClass(/show/);
        await expect.poll(() => sshAttempts(page)).toHaveLength(0);
    });
}

for (const layout of [2, 4]) {
    test(`empty split workspace keeps all ${layout} connection actions reachable`, async ({page}) => {
        await page.setViewportSize({width: 1440, height: 662});
        await expect.poll(() => page.evaluate(() => window.ProfileManager.profilesLoaded)).toBe(true);
        await page.evaluate(() => window.ProfileManager.setProfiles([]));
        await page.locator('#workspaceLayoutPicker > summary').click();
        await page.locator(`.split-btn[data-layout="${layout}"]`).click();
        const launchers = page.locator('.profile-launcher');
        await expect(launchers).toHaveCount(layout);
        for (const launcher of await launchers.all()) {
            const button = launcher.locator('.profile-launcher-new');
            await button.scrollIntoViewIfNeeded();
            await expect(button).toBeInViewport({ratio: 1});
            expect(await launcher.evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
        }
        await launchers.last().locator('.profile-launcher-new').click();
        await expect(page.locator('#connectionModal')).toHaveClass(/show/);
        await expect.poll(() => sshAttempts(page)).toHaveLength(0);
    });
}

for (const width of [390, 1440]) {
    test(`populated launcher retains its header and scroll layout at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 844});
        const launcher = page.locator('.profile-launcher').first();
        await expect(launcher.locator('.profile-launcher-card').first()).toBeVisible();
        const styles = await launcher.evaluate(element => {
            const launcherStyle = getComputedStyle(element);
            const launcherRect = element.getBoundingClientRect();
            const searchRect = element.querySelector('.profile-launcher-search').getBoundingClientRect();
            return {
                titleSize: getComputedStyle(element.querySelector('.profile-launcher-title')).fontSize,
                sectionsFlex: getComputedStyle(element.querySelector('.profile-launcher-sections')).flexGrow,
                sectionsMaxHeight: getComputedStyle(element.querySelector('.profile-launcher-sections')).maxHeight,
                searchOffset: (searchRect.left + searchRect.right) / 2 - launcherRect.left - element.clientLeft - element.clientWidth / 2,
                searchWidth: searchRect.width,
                contentWidth: element.clientWidth - parseFloat(launcherStyle.paddingLeft) - parseFloat(launcherStyle.paddingRight),
            };
        });
        expect(styles.titleSize).toBe(width < 768 ? '24px' : '28px');
        expect(styles.sectionsFlex).toBe('1');
        expect(styles.sectionsMaxHeight).toBe('none');
        expect(Math.abs(styles.searchOffset)).toBeLessThanOrEqual(1);
        expect(Math.abs(styles.searchWidth - Math.min(920, styles.contentWidth))).toBeLessThanOrEqual(1);
    });
}

test('an empty pane asks for the destination and offers what was used last', async ({page}) => {
    await page.setViewportSize({width: 1440, height: 900});
    const launcher = page.locator('.terminal-pane.active .profile-launcher');
    const titles = launcher.locator('.profile-launcher-section-title:visible');
    await expect(page.locator('#sessionNotepad')).toBeHidden();
    await expect(launcher.locator('.profile-launcher-title')).toHaveText('Where do you want to connect?');
    await expect(titles.first()).toHaveText('Favorites');

    await page.evaluate(() => {
        const {host, port, username} = window.ProfileManager.profiles.find(profile => profile.name === 'Ops second');
        window.ConnectionHistory.addConnection(host, port, username, 'key');
        SessionManager.detachedSessions['waiting'] = {session_id: 'waiting', host: 'detached.example', port: 22,
            username: 'tester', display_name: 'Nightly build'};
        SessionManager.refreshEmptyPanes();
        window.__resumed = [];
        SessionManager.resumeDetached = id => window.__resumed.push(id);
    });
    await expect(titles.nth(0)).toHaveText('Continue working');
    await expect(titles.nth(1)).toHaveText('Recently connected');
    await expect(launcher.locator('.profile-launcher-section').nth(1).locator('.profile-launcher-name')).toHaveText([/Ops second$/]);
    await expect(launcher.locator('.profile-launcher-card[data-profile-id="ops-second"]')).toHaveCount(1);
    await launcher.getByRole('button', {name: /Nightly build/}).click();
    expect(await page.evaluate(() => window.__resumed)).toEqual(['waiting']);

    // A split pane has room for the field and the last hosts only.
    await page.locator('#workspaceLayoutPicker > summary').click();
    await page.locator('.split-btn[data-layout="2"]').click();
    await expect(launcher.locator('.profile-launcher-search')).toBeVisible();
    await expect(titles).toHaveText(['Recently connected']);
    // A search still reaches every host.
    await launcher.locator('.profile-launcher-search').fill('passworduser');
    await expect(launcher.locator('.profile-launcher-card:visible')).toHaveCount(1);
});

test('a typed user@host opens the form unless a saved host fits', async ({page}) => {
    const launcher = page.locator('.terminal-pane.active .profile-launcher');
    const search = launcher.locator('.profile-launcher-search');
    await search.fill('operator@typed.example:2200');
    await search.press('Enter');
    await expectReviewDialogState(page, {host: 'typed.example', port: '2200', username: 'operator', authType: 'password'});
    await expect(page.locator('#passwordInput')).toBeFocused();
    await expect.poll(() => sshAttempts(page)).toHaveLength(0);
    await page.locator('#cancelConnectionBtn').click();

    const saved = await page.evaluate(() => window.ProfileManager.profiles.find(profile => profile.name === 'Usable key'));
    await search.fill(`${saved.username}@${saved.host}`);
    await expect(launcher.locator('.profile-launcher-typed')).toHaveCount(0);
    await search.press('Enter');
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
    expect((await sshAttempts(page))[0].payload).toMatchObject({host: saved.host, username: saved.username, auth_type: 'key'});
});

test('a typed IPv6 address in brackets finds the saved host', async ({page}) => {
    await page.evaluate(() => window.ProfileManager.setProfiles(window.ProfileManager.profiles.map(profile => (
        profile.id === 'usable-key' ? {...profile, host: '2001:db8::1'} : profile))));
    const launcher = page.locator('.terminal-pane.active .profile-launcher');
    for (const typed of ['keyuser@[2001:db8::1]', 'keyuser@[2001:db8::1]:22']) {
        await launcher.locator('.profile-launcher-search').fill(typed);
        await expect(launcher.locator('.profile-launcher-card')).toHaveCount(1);
        await expect(launcher.locator('.profile-launcher-card')).toHaveAttribute('data-profile-id', 'usable-key');
    }
    await launcher.locator('.profile-launcher-search').press('Enter');
    await expect.poll(() => sshAttempts(page)).toHaveLength(1);
});

test('the workspace leaves out the hosts that the open host list shows', async ({page}) => {
    await page.setViewportSize({width: 1440, height: 900});
    const others = page.locator('.terminal-pane.active .profile-launcher-all');
    await expect(others).toBeVisible();
    await page.locator('#toggleHostRail').click();
    await expect(others).toBeHidden();
    await page.locator('#toggleHostRail').click();
    await expect(others).toBeVisible();
});
