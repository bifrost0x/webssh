const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

test('assigning a session to another pane moves it and clears the previous target', async ({page}) => {
    await login(page);
    await page.evaluate(() => new Promise(resolve => socket.emit('e2e_workspace_restore', {count: 1}, resolve)));
    try {
        await page.reload();
        await page.locator('#workspaceNavBtn').click();
        await expect(page.locator('.session-tab')).toHaveCount(1);
        const id = await page.evaluate(() => {
            const id = SessionManager.getAllSessions()[0].id;
            SessionManager.showPaneAssignmentModal(2);
            return id;
        });
        await page.locator('input[name="pane-0"]').first().locator('..').click();
        await page.locator('input[name="pane-1"]').first().locator('..').click();
        await expect(page.locator('input[name="pane-0"][value="__empty__"]')).toBeChecked();
        await page.locator('#applyPaneAssignment').click();
        expect(await page.evaluate(() => SessionManager.paneAssignments)).toEqual([null, id]);
        await expect(page.locator('#terminalGrid .terminal-pane').nth(1).locator('.terminal-wrapper')).toHaveCount(1);
        await page.evaluate(id => SessionManager.applyPaneAssignments(2, [id, id]), id);
        expect(await page.evaluate(() => SessionManager.paneAssignments)).toEqual([id, null]);
        await expect(page.locator('#terminalGrid .terminal-pane').first().locator('.terminal-wrapper')).toHaveCount(1);
    } finally {
        await page.evaluate(() => new Promise(resolve => socket.emit('e2e_workspace_restore', {count: 0}, resolve)));
    }
});

test('the split dialog offers the open sessions for the empty panes', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        for (const id of ['split-one', 'split-two', 'split-three']) {
            SessionManager.createSession({session_id: id, host: `${id}.example`, username: 'ops', port: 22});
        }
        SessionManager.assignSessionToPane('split-two', 0);
        SessionManager.showPaneAssignmentModal(4);
    });
    const choice = pane => page.locator(`input[name="pane-${pane}"]:checked`);
    await expect(choice(0)).toHaveValue('split-two');
    await expect(choice(1)).toHaveValue('split-one');
    await expect(choice(2)).toHaveValue('split-three');
    await expect(choice(3)).toHaveValue('__empty__');
});
