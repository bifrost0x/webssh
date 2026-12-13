const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

async function openWorkflow(page, schedule) {
    const state = {
        books: [{id: 'patch', name: 'Patch', steps: [{name: 'Identity', command: 'id', timeout: 30, sudo: false}], stop_on_error: true}],
        schedules: [{id: 'nightly', runbook_id: 'patch', name: 'Patch', cron: '0 3 * * *', timezone: 'UTC', enabled: true, profile_ids: ['host'], groups: [], ...schedule}],
        saved: 0, deleted: 0,
    };
    await login(page, 'e2e_admin', {workspace: false});
    await page.route('**/api/automation/state', route => route.fulfill({json: {enabled: true, runbooks: state.books,
        profiles: [{id: 'host', name: 'Host', host: 'host.invalid', username: 'op', auth_type: 'key', supported: true}]}}));
    await page.route('**/api/automation/schedules', route => route.fulfill({json: {schedules: state.schedules}}));
    await page.route('**/api/automation/runs', route => route.fulfill({json: {runs: []}}));
    await page.route('**/api/automation/runbooks', route => {
        state.saved += 1;
        const book = route.request().postDataJSON();
        state.books = [book];
        state.schedules = state.schedules.map(item => ({...item, running: false, next_due: null, last_status: 'needs_review'}));
        return route.fulfill({json: {runbook: book}});
    });
    await page.route('**/api/automation/runbooks/patch', route => {
        state.deleted += 1;
        state.books = [];
        return route.fulfill({json: {success: true}});
    });
    await page.goto('/automation');
    await page.locator('[data-auto-tab=runbooks]').click();
    await expect(page.locator('#runbookName')).toHaveValue('Patch');
    return state;
}

test('saving a changed workflow names the schedules that need a new approval', async ({page}) => {
    const state = await openWorkflow(page, {next_due: '2030-01-01T03:00:00Z'});
    await page.locator('#saveRunbook').click();
    await expect.poll(() => state.saved).toBe(1);
    await expect(page.locator('#automationNotice')).not.toContainText('approve');

    state.schedules = state.schedules.map(item => ({...item, last_status: null}));
    await page.locator('#runbookName').fill('Patch hosts');
    await page.locator('#saveRunbook').click();
    await expect(page.locator('#automationNotice')).toContainText('03:00 · UTC');
    await expect(page.locator('#automationNotice')).toBeInViewport();
    await page.locator('#automationNotice').getByRole('button', {name: 'Open schedules'}).click();
    await expect(page.locator('#scheduleList')).toContainText('Review required');
    await expect(page.locator('#scheduleList')).not.toContainText('Next run');
});

test('a change that stops a scheduled run asks first', async ({page}) => {
    const state = await openWorkflow(page, {running: true, last_status: 'running'});
    await page.locator('#runbookName').fill('Patch hosts');
    await page.locator('#saveRunbook').click();
    const prompt = page.locator('#automationPrompt');
    await expect(prompt).toContainText('even to the name');
    await expect(prompt.locator('#promptLabel')).toBeHidden();
    await prompt.getByRole('button', {name: 'Cancel', exact: true}).click();
    expect(state.saved).toBe(0);
    await expect(page.locator('#runbookName')).toHaveValue('Patch hosts');
    await page.locator('#saveRunbook').click();
    await prompt.getByRole('button', {name: 'Save and stop run', exact: true}).click();
    await expect.poll(() => state.saved).toBe(1);
});

test('deleting a workflow names its schedules and leaves a clear way out', async ({page}) => {
    const state = await openWorkflow(page, {running: true, last_status: 'running'});
    await page.locator('#deleteRunbook').click();
    const prompt = page.locator('#automationPrompt');
    await expect(prompt).toContainText('03:00 · UTC');
    await expect(prompt).toContainText('A scheduled run is in progress');
    await prompt.getByRole('button', {name: 'Delete', exact: true}).click();
    await expect.poll(() => state.deleted).toBe(1);
    await page.locator('[data-auto-tab=schedules]').click();
    await page.locator('#scheduleList').getByRole('button', {name: 'Review schedule', exact: true}).click();
    await expect(page.locator('#automationError')).toContainText('was deleted');
    await expect(page.locator('#scheduleList')).toBeVisible();
});

test('a schedule that stopped names the change and is approved again in place', async ({page}) => {
    await openWorkflow(page, {enabled: false, last_status: 'needs_review', review_reason: 'host_changed', review_host: 'Host'});
    const previews = [];
    await page.route('**/api/automation/schedules/preview', route => {
        previews.push(route.request().postDataJSON());
        return route.fulfill({json: {intent: 'again', confirmation: '1', expires_in: 300, next_runs: ['2030-01-01T03:00:00Z'],
            runbook: {name: 'Patch', steps: [{name: 'Identity', command: 'id', timeout: 30}]},
            targets: [{name: 'Host', host: 'host.invalid', username: 'op', port: 22}]}});
    });
    await page.locator('[data-auto-tab=schedules]').click();
    const list = page.locator('#scheduleList');
    await expect(list).toContainText('Host: The connection of this host was changed after the approval.');
    await list.getByRole('button', {name: 'Approve again', exact: true}).click();
    await expect(page.locator('#scheduleReview')).toContainText('op@host.invalid:22');
    expect(previews).toEqual([{runbook_id: 'patch', profile_ids: ['host'], groups: [], cron: '0 3 * * *', timezone: 'UTC', schedule_id: 'nightly'}]);
});

test('a schedule without its workflow offers no new approval', async ({page}) => {
    await openWorkflow(page, {enabled: false, last_status: 'needs_review', review_reason: 'workflow_deleted', review_host: null});
    await page.locator('[data-auto-tab=schedules]').click();
    await expect(page.locator('#scheduleList')).toContainText('The workflow was deleted.');
    await expect(page.locator('#scheduleList').getByRole('button', {name: 'Approve again', exact: true})).toHaveCount(0);
});
