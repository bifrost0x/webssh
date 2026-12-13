const {test, expect} = require('playwright/test');
const {assertNoExternalRequests, login, setPageTransport} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

const book = {id: 'disk', name: 'Disk check', stop_on_error: true, steps: [{name: 'Free space', command: 'df -hP', timeout: 30, sudo: false}]};
const host = {id: 'h1', name: 'web-01', host: 'web-01.invalid', username: 'ops', auth_type: 'key', supported: true};
const schedule = (id, name, extra) => ({id, runbook_id: 'disk', name, cron: '30 6 * * *', timezone: 'UTC', profile_ids: ['h1'], groups: [], enabled: true, last_status: null, ...extra});

async function openAutomation(page, {schedules = [], runs = []} = {}) {
    await login(page, 'e2e_admin', {workspace: false});
    await page.route('**/api/automation/state', route => route.fulfill({json: {enabled: true, runbooks: [book], profiles: [host]}}));
    await page.route('**/api/automation/schedules', route => route.fulfill({json: {schedules}}));
    await page.route('**/api/automation/runs', route => route.fulfill({json: {runs}}));
    await page.locator('#automationNavBtn').click();
}

test('the page opens with its workflows and shows what is planned under Schedules', async ({page}) => {
    const run = {id: 'r1', runbook_id: 'disk', schedule_id: 'next', name: 'Disk check', status: 'succeeded', created_at: new Date(Date.now() - 3600000).toISOString(),
        targets: [{id: 'h1', name: 'web-01', status: 'succeeded', steps: []}]};
    await openAutomation(page, {runs: [run, {...run, id: 'r2', schedule_id: null}], schedules: [
        schedule('off', 'Paused check', {enabled: false, last_status: 'paused'}),
        schedule('later', 'Missed check', {next_due: '2099-02-01T06:30:00Z', last_status: 'missed'}),
        schedule('next', 'Next check', {next_due: '2099-01-01T06:30:00Z', last_status: 'succeeded'}),
        schedule('broken', 'Changed check', {last_status: 'needs_review', review_reason: 'workflow_changed'}),
    ]});
    await expect(page.locator('#workflowDetail h2')).toHaveText('Disk check');
    const tab = page.locator('[data-auto-tab="schedules"]');
    await expect(tab.locator('#scheduleCount')).toHaveText('!');
    await tab.click();
    const rows = page.locator('#auto-schedules .automation-schedule');
    await expect(rows.locator('.automation-schedule-heading strong')).toHaveText(['Changed check', 'Next check', 'Missed check', 'Paused check']);
    // Only the planned runs of a schedule stand beside it.
    await expect(rows.nth(1).locator('.automation-recent-run')).toHaveCount(1);
    await expect(rows.nth(2)).toContainText('WebSSH was not running at the planned time.');
    await rows.nth(1).locator('.automation-recent-run').click();
    await expect(page.locator('[data-auto-tab="runs"]')).toHaveAttribute('aria-current', 'page');
});

test('a paused schedule resumes through the review of what will run', async ({page}) => {
    let asked;
    await page.route('**/api/automation/schedules/preview', route => {
        asked = route.request().postDataJSON();
        return route.fulfill({json: {runbook: book, targets: [host], confirmation: '1', intent: 'frozen', next_runs: ['2099-01-01T06:30:00Z'], expires_in: 300}});
    });
    await openAutomation(page, {schedules: [schedule('off', 'Paused check', {enabled: false, last_status: 'paused'})]});
    await page.locator('[data-auto-tab="schedules"]').click();
    await page.locator('#auto-schedules').getByRole('button', {name: 'Resume', exact: true}).click();
    await expect(page.locator('#scheduleReview')).toBeVisible();
    await expect(page.locator('#scheduleReviewContent')).toContainText('df -hP');
    expect(asked).toMatchObject({schedule_id: 'off', runbook_id: 'disk', cron: '30 6 * * *', timezone: 'UTC', profile_ids: ['h1']});
});

test('without a schedule the page says how to plan a workflow', async ({page}) => {
    await openAutomation(page);
    await page.locator('[data-auto-tab="schedules"]').click();
    const empty = page.locator('#auto-schedules .automation-results-empty');
    await expect(empty).toBeVisible();
    await empty.getByRole('button', {name: 'New schedule', exact: true}).click();
    const prompt = page.locator('#automationPrompt');
    if (await prompt.isVisible()) await prompt.getByRole('button', {name: 'Continue', exact: true}).click();
    await expect(page.locator('[name=automationWhen][value=schedule]')).toBeChecked();
});

test('over plain HTTP the page explains itself instead of staying empty', async ({page}) => {
    await setPageTransport(page, {automationSecure: false});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/automation');
    await expect(page.locator('#automationInsecure')).toBeVisible();
    await expect(page.locator('#automationInsecure a')).toHaveAttribute('href', /Reverse-Proxy/);
    await expect(page.locator('#automationApp')).toBeHidden();
    await expect(page.locator('#automationError')).toBeHidden();
});
