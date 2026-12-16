const { test, expect } = require('playwright/test');
const { login, assertNoExternalRequests } = require('./helpers');

// The seed shares two directories of the scratch tree with e2e_local:
// "Team share" read-write, "Archive" read-only (tests/e2e/seed.json).

test.use({ viewport: { width: 1440, height: 900 } });

async function openLauncher(page, username = 'e2e_local') {
    await login(page, username);
    await page.evaluate(() => {
        openFileManager();
        window.sftpFileManager.openSourceLauncher('left');
    });
}

async function openLocal(page, name) {
    await openLauncher(page);
    const row = page.locator('#shellGroups [data-place="local"] .shell-host', { hasText: `Local: ${name}` });
    await expect(row).toBeVisible();
    await row.click();
    await expect(page.locator('#fmLeftIdentity')).toContainText(`Local: ${name}`);
}

const listed = page => page.locator('#fmLeftList .fm-file-item');

test('only granted accounts see the local directories', async ({ page }) => {
    await openLauncher(page, 'e2e_user');
    await expect(page.locator('#shellGroups .shell-host').first()).toBeVisible();
    await expect(page.locator('#shellGroups .shell-host, .fm-source-row', { hasText: 'Local:' })).toHaveCount(0);
    // Asking for a source that is not shared answers like an unknown one.
    const answer = await page.evaluate(() => new Promise(resolve => {
        window.socket.once('local_source_error', resolve);
        window.socket.emit('open_local_source', { source_id: 'local:e2e_rw', request_id: 'probe-1' });
    }));
    expect(answer.code).toBe('SOURCE_UNAVAILABLE');
});

test('a read-write local directory supports the file workflow', async ({ page }) => {
    await openLocal(page, 'Team share');
    await expect(page.locator('#fmLeftIdentity')).toContainText('Read and write');
    // Upload a new file.
    await page.evaluate(async () => {
        const manager = window.sftpFileManager;
        await manager.uploadDesktopFilesToSSH([new File(['hello from e2e\n'], 'hello.txt', { type: 'text/plain' })], manager.panes.left);
    });
    await expect(listed(page).filter({ hasText: 'hello.txt' })).toHaveCount(1, { timeout: 15000 });
    // A second upload of the same name asks, as for SFTP; Overwrite replaces it.
    await page.evaluate(async () => {
        const manager = window.sftpFileManager;
        await manager.uploadDesktopFilesToSSH([new File(['replaced by e2e\n'], 'hello.txt', { type: 'text/plain' })], manager.panes.left);
    });
    const dialog = page.locator('.fm-conflict-dialog');
    await expect(dialog).toBeVisible({ timeout: 15000 });
    await dialog.locator('[data-conflict-action="replace"]').click();
    await expect(dialog).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('preview_file', { source_id: manager.getPaneSourceId('left'), path: '/hello.txt', request_id: `p${Date.now()}` },
            reply => resolve(reply?.content || ''));
    })), { timeout: 15000 }).toContain('replaced by e2e');
    // Create a folder through the server.
    const created = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('create_directory', {
            source_id: manager.getPaneSourceId('left'), remote_path: '/reports',
            request_id: manager.registerOperationRequest(manager.getPaneSourceId('left'), 'create_directory'),
        }, resolve);
    }));
    expect(created?.success).not.toBe(false);
    // Rename never replaces an existing name.
    const conflict = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('rename_file', {
            source_id: manager.getPaneSourceId('left'), old_path: '/hello.txt', new_path: '/reports',
            request_id: manager.registerOperationRequest(manager.getPaneSourceId('left'), 'rename_file'),
        }, resolve);
    }));
    expect(conflict?.success).toBe(false);
    expect(conflict?.code).toBe('CONFLICT');
    const moved = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('rename_file', {
            source_id: manager.getPaneSourceId('left'), old_path: '/hello.txt', new_path: '/reports/hello.txt',
            request_id: manager.registerOperationRequest(manager.getPaneSourceId('left'), 'rename_file'),
        }, resolve);
    }));
    expect(moved?.success).not.toBe(false);
    // Read it back through the editor route.
    const opened = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('open_file_for_edit', {
            source_id: manager.getPaneSourceId('left'), path: '/reports/hello.txt', request_id: 'edit-1',
        }, resolve);
    }));
    expect(opened?.content ?? opened?.file_content ?? '').toContain('replaced by e2e');
    // A path that climbs out is refused.
    const escape = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('preview_file', {
            source_id: manager.getPaneSourceId('left'), path: '/../data/secret_key', request_id: 'preview-1',
        }, resolve);
    }));
    expect(escape?.success).toBe(false);
    // Delete the folder recursively.
    const deleted = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('delete_item', {
            source_id: manager.getPaneSourceId('left'), path: '/reports',
            request_id: manager.registerOperationRequest(manager.getPaneSourceId('left'), 'delete_item'),
        }, resolve);
    }));
    expect(deleted?.success).not.toBe(false);
    await assertNoExternalRequests(page);
});

test('a read-only local directory lists and reads but refuses changes', async ({ page }) => {
    await openLocal(page, 'Archive');
    await expect(page.locator('#fmLeftIdentity')).toContainText('Read-only');
    await expect(listed(page).filter({ hasText: 'readme.txt' })).toHaveCount(1);
    await expect(page.locator('#fmLeftPane [data-pane-action="upload"]')).toBeDisabled();
    const refused = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('create_directory', {
            source_id: manager.getPaneSourceId('left'), remote_path: '/new',
            request_id: manager.registerOperationRequest(manager.getPaneSourceId('left'), 'create_directory'),
        }, resolve);
    }));
    expect(refused?.success).toBe(false);
    const preview = await page.evaluate(() => new Promise(resolve => {
        const manager = window.sftpFileManager;
        window.socket.emit('preview_file', {
            source_id: manager.getPaneSourceId('left'), path: '/readme.txt', request_id: 'preview-2',
        }, resolve);
    }));
    expect(preview?.content).toContain('Shared read-only.');
});

test('the administration view lists the local directories and their state', async ({ page }) => {
    await login(page, 'e2e_admin', { workspace: false });
    await page.goto('/admin#integrations');
    const panel = page.locator('#localSourcesPanel');
    await expect(panel).toBeVisible();
    await expect(panel.locator('#localSourcesList tr')).toHaveCount(2);
    await expect(panel.locator('#localSourcesList')).toContainText('Team share');
    await expect(panel.locator('#localSourcesList')).toContainText('Ready');
    await expect(panel.locator('#localSourcesList')).toContainText('Read-only');
});

// A long state with its reason wraps in its cell: in German and French the
// table stays inside its panel at desktop width.
test('a long local directory state wraps inside the panel', async ({ page }) => {
    await page.route('**/admin/api/local-sources', route => route.fulfill({json: {enabled: true, configured: true, sources: [{
        id: 'share', name: 'Team share', path: '/srv/share', mode: 'read-write', marker: '.webssh-source',
        state: 'partly_checked', state_reason: 'unreadable_folders', state_folder: 'mnt/lost+found',
        hanging_calls: 0, mounted_read_only: false, granted_users: 2, roles: ['admin'],
    }, {
        id: 'archive', name: 'Archive', path: '/srv/archive', mode: 'read-only', marker: '.webssh-source',
        state: 'unverified', state_reason: 'time_limit', hanging_calls: 0, mounted_read_only: false, granted_users: 0, roles: [],
    }]}}));
    await login(page, 'e2e_admin', { workspace: false });
    await page.goto('/admin#integrations');
    for (const language of ['de', 'fr']) {
        await page.evaluate(lang => window.i18n.setLanguage(lang), language);
        const panel = page.locator('#localSourcesPanel');
        await panel.locator('#localSourcesRefresh').click();
        await expect(panel.locator('#localSourcesList tr')).toHaveCount(2);
        await expect(panel.locator('#localSourcesList')).toContainText('lost+found');
        const sizes = await panel.locator('#localSourcesTableWrap').evaluate(wrap => ({
            wrap: wrap.clientWidth, table: wrap.querySelector('table').scrollWidth,
        }));
        expect(sizes.table, language).toBeLessThanOrEqual(sizes.wrap);
    }
});
