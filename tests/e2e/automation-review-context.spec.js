const {test, expect} = require('playwright/test');
const {login, newWorkflow, reviewScreenshot, runOnSchedule, stepCommand} = require('./helpers');

for (const change of ['schedule', 'navigation', 'command']) {
    test(`delayed review rejects changed ${change} context`, async ({page}) => {
        await login(page, 'e2e_user', {workspace:false});
        await page.goto('/automation');
        await newWorkflow(page);
        await page.locator('#runbookName').fill('Review context');
        await page.locator('[data-field=name]').fill('Identity');
        await stepCommand(page).fill('id');
        await page.locator('#targetGroups').getByLabel('Automation lab (1)', {exact:true}).check();
        const scheduled = change !== 'command';
        if (scheduled) {
            await runOnSchedule(page);
            await page.locator('#scheduleTimezone').fill('UTC');
        }
        let release, seen;
        const gate = new Promise(resolve => { release = resolve; });
        const received = new Promise(resolve => { seen = resolve; });
        await page.route(scheduled ? '**/api/automation/schedules/preview' : '**/api/automation/preview', async route => {
            const response = await route.fetch();
            expect(response.ok()).toBe(true);
            seen(); await gate; await route.fulfill({response});
        });
        await page.locator('#reviewWorkspace').click();
        await received;
        if (change === 'schedule') await page.locator('#scheduleTime').fill('17:42');
        if (change === 'navigation') await page.locator('#overviewNavBtn').click();
        if (change === 'command') await stepCommand(page).fill('pwd');
        release();
        await expect(page.locator('body')).not.toHaveAttribute('aria-busy', 'true');
        await expect(page.locator(scheduled ? '#scheduleReview' : '#runPreview')).toBeHidden();
        if (change === 'schedule') await expect(page.locator('#scheduleTime')).toHaveValue('17:42');
        if (change === 'command') await expect(stepCommand(page)).toHaveValue('pwd');
        if (change !== 'navigation') {
            await expect(page.locator('#automationError')).toContainText('changed while the preview was loading');
            await page.locator('#reviewWorkspace').click();
            await expect(page.locator(scheduled ? '#scheduleReview' : '#runPreview')).toBeVisible();
            await expect(page.locator(scheduled ? '#scheduleReviewContent' : '#automationPreviewContent')).toContainText(scheduled ? '17:42' : 'pwd');
        }
    });
}

test('existing schedule edits persist in place and can be paused after reapproval', async ({page}, info) => {
    test.setTimeout(90000);
    await login(page, 'e2e_user', {workspace:false});
    await page.goto('/automation');
    await newWorkflow(page);
    const name = 'Schedule edit ' + Date.now();
    await page.locator('#runbookName').fill(name);
    await page.locator('[data-field=name]').fill('Identity');
    await stepCommand(page).fill('id');
    await page.locator('#targetGroups').getByLabel('Automation lab (1)', {exact:true}).check();
    await runOnSchedule(page);
    // A future annual slot avoids dispatching a background job during this UI test.
    await page.locator('#scheduleFrequency').selectOption('custom');
    await page.locator('#scheduleCron').fill('0 0 1 1 *');
    await page.locator('#scheduleTimezone').fill('UTC');
    async function approve() {
        await page.locator('#reviewWorkspace').click();
        await page.locator('#scheduleConfirmation').fill('1');
        await page.locator('#scheduleStartForm button[type=submit]').click();
        const dialog = page.locator('#automationPrompt');
        await expect(dialog).toBeVisible();
        if (await page.locator('#promptSelect').isVisible()) {
            await page.locator('#promptSelect').selectOption('password');
            await dialog.getByRole('button', {name:'Continue',exact:true}).click();
        }
        await page.locator('#promptInput').fill('browser-password');
        await dialog.getByRole('button', {name:'Continue',exact:true}).click();
        await expect(page.locator('#scheduleReview')).toBeHidden();
        // The approved schedule is shown among the schedules.
        await expect(page.locator('[data-auto-tab="schedules"]')).toHaveAttribute('aria-current', 'page');
    }
    await approve();
    const before = await page.request.get('/api/automation/schedules');
    const original = (await before.json()).schedules.find(item => item.name === name);
    const row = page.locator('#auto-schedules .automation-schedule').filter({hasText: name});
    await row.getByRole('button', {name:'Change',exact:true}).click();
    await expect(page.locator('#scheduleCron')).toHaveValue('0 0 1 1 *');
    await page.locator('#scheduleCron').fill('15 3 2 1 *');
    await approve();
    const after = (await (await page.request.get('/api/automation/schedules')).json()).schedules.filter(item => item.name === name);
    expect(after).toHaveLength(1);
    expect(after[0].id).toBe(original.id);
    expect(after[0].cron).toBe('15 3 2 1 *');
    expect(after[0].enabled).toBe(true);
    await row.getByRole('button', {name:'Pause schedule',exact:true}).click();
    await expect(row).toContainText('Paused');
    await reviewScreenshot(page, {path:info.outputPath('edited-paused-schedule.png'),fullPage:true});
});
