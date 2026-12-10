const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

// On phones each admin table cell is a label column and a value column.
// Badges stay compact and notes such as "(you)" stay in the value column.
test('admin tables on a phone keep values in the value column', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings#users');
    const userCell = page.locator('#adminUsersTable tbody td', {hasText: '(you)'});
    await expect(userCell).toBeVisible();
    const note = await userCell.evaluate(td => {
        const span = td.querySelector('.admin-muted');
        const valueStart = td.getBoundingClientRect().left
            + parseFloat(getComputedStyle(td).paddingLeft)
            + parseFloat(getComputedStyle(td).gridTemplateColumns.split(' ')[0])
            + parseFloat(getComputedStyle(td).columnGap);
        return {left: span.getBoundingClientRect().left, valueStart};
    });
    expect(note.left).toBeGreaterThanOrEqual(note.valueStart - 1);
    const badgeWidths = await page.locator('#adminUsersTable .admin-badge')
        .evaluateAll(badges => badges.map(badge => badge.getBoundingClientRect().width));
    expect(badgeWidths.length).toBeGreaterThan(0);
    for (const width of badgeWidths) expect(width).toBeLessThan(120);

    await page.goto('/settings#audit');
    const level = page.locator('#adminAuditTable .admin-badge').first();
    await expect(level).toBeVisible();
    expect((await level.boundingBox()).width).toBeLessThan(120);
});

test('admin tables keep their desktop layout', async ({page}) => {
    await page.setViewportSize({width: 1440, height: 900});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings#users');
    const userCell = page.locator('#adminUsersTable tbody td', {hasText: '(you)'});
    await expect(userCell).toBeVisible();
    expect(await userCell.evaluate(td => getComputedStyle(td).display)).toBe('table-cell');
});
