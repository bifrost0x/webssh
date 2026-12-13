const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, editWorkflow, showWorkflow} = require('./helpers');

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
    return state;
}

test('saving a changed workflow names the schedules that need a new approval', async ({page}) => {
    const state = await openWorkflow(page, {next_due: '2030-01-01T03:00:00Z'});
    await editWorkflow(page, 'Patch');
    await page.locator('#saveRunbook').click();
    await expect.poll(() => state.saved).toBe(1);
    await expect(page.locator('#automationNotice')).not.toContainText('approve');

    state.schedules = state.schedules.map(item => ({...item, last_status: null}));
    await page.locator('#runbookName').fill('Patch hosts');
    await page.locator('#saveRunbook').click();
    await expect(page.locator('#automationNotice')).toContainText('03:00 · UTC');
    await expect(page.locator('#automationNotice')).toBeInViewport();
    await page.locator('#automationNotice').getByRole('button', {name: 'Open schedules'}).click();
    const schedule = page.locator('#auto-schedules .automation-schedule');
    await expect(schedule).toContainText('Review required');
    await expect(schedule).not.toContainText('Next run');
    await page.locator('[data-auto-tab="library"]').click();
    await expect(page.locator('#runbookList')).toContainText('Review required');
});

test('a change that stops a scheduled run asks first', async ({page}) => {
    const state = await openWorkflow(page, {running: true, last_status: 'running'});
    await editWorkflow(page, 'Patch');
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
    await (await showWorkflow(page, 'Patch')).getByRole('button', {name: 'Delete workflow', exact: true}).click();
    const prompt = page.locator('#automationPrompt');
    await expect(prompt).toContainText('03:00 · UTC');
    await expect(prompt).toContainText('A scheduled run is in progress');
    await prompt.getByRole('button', {name: 'Delete', exact: true}).click();
    await expect.poll(() => state.deleted).toBe(1);
    // The schedule outlives its workflow and stays in the list until it is deleted.
    const detail = await showWorkflow(page, 'Patch');
    await expect(detail).toContainText('The workflow of this schedule was deleted');
    await expect(detail.getByRole('button', {name: 'Execute now', exact: true})).toHaveCount(0);
    await expect(detail.getByRole('button', {name: 'Change', exact: true})).toHaveCount(0);
    await expect(detail.locator('.automation-schedule').getByRole('button', {name: 'Delete', exact: true})).toBeVisible();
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
    const list = (await showWorkflow(page, 'Patch')).locator('.automation-schedule');
    await expect(list).toContainText('Host: The connection of this host was changed after the approval.');
    await list.getByRole('button', {name: 'Approve again', exact: true}).click();
    await expect(page.locator('#scheduleReview')).toContainText('op@host.invalid:22');
    expect(previews).toEqual([{runbook_id: 'patch', profile_ids: ['host'], groups: [], cron: '0 3 * * *', timezone: 'UTC', schedule_id: 'nightly'}]);
});

test('an approval from the list of schedules keeps an unsaved draft', async ({page}) => {
    await openWorkflow(page, {enabled: false, last_status: 'needs_review', review_reason: 'host_changed', review_host: 'Host'});
    await page.route('**/api/automation/schedules/preview', route => route.fulfill({json: {intent: 'again', confirmation: '1', expires_in: 300,
        next_runs: ['2030-01-01T03:00:00Z'], runbook: {id: 'patch', name: 'Patch', steps: [{name: 'Identity', command: 'id', timeout: 30}]},
        targets: [{name: 'Host', host: 'host.invalid', username: 'op', port: 22}]}}));
    await page.route('**/api/account/step-up/intents', route => route.fulfill({json: {intent: 'account-intent', methods: ['password'], preferred_method: 'password'}}));
    await page.route('**/api/account/step-up/password', route => route.fulfill({json: {grant: 'synthetic-grant'}}));
    await editWorkflow(page, 'Patch');
    await page.locator('#runbookName').fill('Unsaved name');
    await page.locator('[data-auto-tab="schedules"]').click();
    await page.locator('#auto-schedules').getByRole('button', {name: 'Approve again', exact: true}).click();
    await page.locator('#scheduleConfirmation').fill('1');
    await page.locator('#scheduleStartForm button[type="submit"]').click();
    await page.locator('#automationPrompt input:visible').fill('synthetic-password');
    await page.locator('#automationPrompt button[type="submit"]').click();
    await expect(page.locator('#scheduleReview')).toBeHidden();
    await expect(page.locator('#automationNotice')).toContainText('Schedule enabled');
    await page.locator('[data-auto-tab="library"]').click();
    await expect(page.locator('#runbookName')).toHaveValue('Unsaved name');
});

test('a schedule without its workflow offers no new approval', async ({page}) => {
    await openWorkflow(page, {enabled: false, last_status: 'needs_review', review_reason: 'workflow_deleted', review_host: null});
    const detail = await showWorkflow(page, 'Patch');
    await expect(detail).toContainText('The workflow was deleted.');
    await expect(detail.getByRole('button', {name: 'Approve again', exact: true})).toHaveCount(0);
});

test('with several schedules each one can run on its own hosts', async ({page}) => {
    const state = await openWorkflow(page, {});
    const asked = [];
    await page.route('**/api/automation/schedules/*/preview-run', route => {
        asked.push(new URL(route.request().url()).pathname.split('/').at(-2));
        return route.fulfill({json: {intent: 'one', confirmation: '1', runbook: {name: 'Patch', steps: [{name: 'Identity', command: 'id', timeout: 30}]},
            targets: [{name: 'Host', host: 'host.invalid', username: 'op', port: 22}]}});
    });
    const rows = (await showWorkflow(page, 'Patch')).locator('.automation-schedule');
    await expect(rows).toHaveCount(1);
    await expect(rows.getByRole('button', {name: 'Execute now', exact: true})).toHaveCount(0);
    state.schedules = [...state.schedules, {...state.schedules[0], id: 'weekly', cron: '0 4 * * 0'}];
    await page.evaluate(() => window.WebSSHAutomation.activate());
    await expect(rows).toHaveCount(2);
    await rows.filter({hasText: '04:00'}).getByRole('button', {name: 'Execute now', exact: true}).click();
    await expect(page.locator('#runPreview')).toContainText('op@host.invalid:22');
    expect(asked).toEqual(['weekly']);
});
