const {test, expect} = require('playwright/test');
const {assertNoExternalRequests, login, openProfileManagement} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test('the chosen command goes to the prompt of the open session with the parameters typed here', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        SessionManager.createSession({session_id: 'detail-session', host: 'preview.local', username: 'operator', port: 22});
        window.__inputs = [];
        window.SSHInput = {...window.SSHInput, send: async (id, text) => { window.__inputs.push([id, text]); return true; }};
        SessionManager.switchSession('detail-session');
    });
    await page.locator('#commandLibraryBtn').click();
    await page.locator('#commandLibraryTab').click();
    await page.locator('#commandSearchInput').fill('df');
    const row = page.locator('#commandsList .command-row').filter({hasText: 'Disk Usage'}).first();
    await row.locator('.command-inspect-button').click();
    const details = page.locator('#commandLibraryDetails');
    await expect(details.locator('h2')).toHaveText('Disk Usage');
    await details.getByLabel('Parameters', {exact: true}).fill('-hT /srv');
    const insert = details.getByRole('button', {name: /^Insert into/});
    await expect(insert).toBeEnabled();
    // Typed parameters survive a refresh of the list.
    await page.evaluate(() => window.CommandLibrary.setCommands([...window.CommandLibrary.commands]));
    await expect(details.locator('.detail-code')).toHaveText('df -hT /srv');
    expect(await page.evaluate(() => window.__inputs)).toEqual([]);
    await insert.click();
    // The text ends without a line break: the user starts it in the terminal.
    await expect.poll(() => page.evaluate(() => window.__inputs)).toEqual([['detail-session', 'df -hT /srv']]);

    // Without a connection the button goes away and the reason is named.
    await page.locator('#commandLibraryBtn').click();
    await page.evaluate(() => {
        SessionManager.sessions['detail-session'].connected = false;
        window.dispatchEvent(new CustomEvent('session-workspace-change'));
    });
    await expect(insert).toHaveCount(0);
    await expect(details).toContainText('Connect an SSH session to enable insertion.');
});

test('a command set shows its steps and stays chosen in the favorites', async ({page}) => {
    await login(page);
    await page.locator('#commandLibraryBtn').click();
    await page.locator('#commandSetsTab').click();
    const row = page.locator('.command-set-management-item').filter({hasText: 'E2E command set'}).first();
    await row.locator('.library-entry-name').click();
    const details = page.locator('#commandSetDetails');
    await expect(details.locator('h2')).toHaveText('E2E command set');
    await expect(row.locator('.library-entry-name')).toHaveAttribute('aria-current', 'true');
    const steps = await page.evaluate(() => window.CommandSetManager.commandSets.find(set => set.id === 'e2e-command-set').steps.length);
    await expect(details.locator('[data-block="steps"] li')).toHaveCount(steps);
    // The hosts that run the set after connecting are named.
    await expect(details.locator('[data-block="usage"] li').first()).toBeVisible();
    await details.locator('.command-favorite').click();
    await page.locator('#commandFavoritesTab').click();
    await page.locator('#commandFavoritesList .library-entry-name').filter({hasText: 'E2E command set'}).click();
    await expect(page.locator('#commandWorkspaceModal .detail-view:visible h2')).toHaveText('E2E command set');
    await page.locator('#commandWorkspaceModal .detail-view:visible .command-favorite').click();
});

test('host details read the private notes once and open their editor', async ({page}) => {
    let reads = 0;
    await page.route('**/api/profiles/*/context', route => {
        reads += 1;
        return route.fulfill({json: {notes: 'Reboot after <b>updates</b>', directories: ['/srv/data'], command_sets: [], revision: 1}});
    });
    await login(page);
    await openProfileManagement(page);
    const details = page.locator('#profileDetailView');
    const rows = page.locator('.profile-inspect-button');
    await rows.filter({hasText: /^Ops first$/}).click();
    await expect(details.locator('h2')).toHaveText('Ops first');
    // Notes are shown as text, never as markup.
    await expect(details.locator('.detail-notes-text')).toHaveText('Reboot after <b>updates</b>');
    await expect(details.locator('[data-block="notes"] b')).toHaveCount(0);
    await expect(details).toContainText('/srv/data');
    await rows.filter({hasText: /^Ops second$/}).click();
    await expect(details.locator('h2')).toHaveText('Ops second');
    await expect(details).toContainText('/srv/data');
    const before = reads;
    await rows.filter({hasText: /^Ops first$/}).click();
    await expect(details.locator('h2')).toHaveText('Ops first');
    await expect(details.locator('.detail-notes-text')).toBeVisible();
    expect(reads).toBe(before);
    await details.locator('[data-profile-action="context"]').click();
    await expect(page.locator('#hostContextModal')).toBeVisible();
});
