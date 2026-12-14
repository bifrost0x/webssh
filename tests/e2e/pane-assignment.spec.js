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
        const tile = pane => page.locator(`.pane-tile-select[data-pane="${pane}"]`);
        await expect(tile(0)).toHaveAttribute('data-value', id);
        await expect(tile(1)).toHaveAttribute('aria-pressed', 'true');
        await page.locator(`.pane-session[data-session="${id}"]`).click();
        await expect(tile(0)).toHaveAttribute('data-value', '__empty__');
        await expect(tile(1)).toHaveAttribute('data-value', id);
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
    const tile = pane => page.locator(`.pane-tile-select[data-pane="${pane}"]`);
    await expect(tile(0)).toHaveAttribute('data-value', 'split-two');
    await expect(tile(1)).toHaveAttribute('data-value', 'split-one');
    await expect(tile(2)).toHaveAttribute('data-value', 'split-three');
    await expect(tile(3)).toHaveAttribute('data-value', '__empty__');
    await expect(tile(3)).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('.pane-session')).toHaveCount(3);

    // Every control works from the keyboard and keeps the focus.
    await page.locator('.pane-tile-action[data-key="new:3"]').press('Enter');
    await expect(tile(3)).toHaveAttribute('data-value', '__new__');
    await expect(page.locator('.pane-tile-action[data-key="clear:3"]')).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(tile(3)).toHaveAttribute('data-value', '__empty__');
    await page.locator('.pane-session[data-session="split-one"]').press('Enter');
    await expect(tile(3)).toHaveAttribute('data-value', 'split-one');
    await expect(tile(1)).toHaveAttribute('data-value', '__empty__');
    await expect(tile(3)).toHaveAttribute('aria-pressed', 'true');
    await page.locator('#applyPaneAssignment').click();
    expect(await page.evaluate(() => SessionManager.paneAssignments)).toEqual(['split-two', null, 'split-three', 'split-one']);
});
