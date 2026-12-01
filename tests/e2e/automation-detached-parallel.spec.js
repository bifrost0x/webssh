const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

// The review warns before the start when a target runs WebSSH itself.
test('review warns about the host that runs WebSSH', async ({page}) => {
    await login(page, 'e2e_user', {workspace:false});
    await page.goto('/automation');
    await page.locator('#newRunbook').click();
    await page.locator('#runbookName').fill('Upgrade own host');
    await page.locator('[data-field=name]').fill('Identity');
    await page.locator('#automationStepDetail textarea').fill('id');
    await page.locator('[data-workspace-view=targets]').click();
    await page.locator('#targetGroups').getByLabel('Automation lab (1)', {exact:true}).check();
    let marked = true, detached = true, served = null, name = '';
    await page.route('**/api/automation/preview', async route => {
        const response = await route.fetch();
        const body = await response.json();
        served = {parallel: body.max_parallel_hosts, detached: body.detached_steps};
        name = body.targets[0].name;
        if (marked) body.targets[0].runs_webssh = true;
        body.max_parallel_hosts = 4;
        body.detached_steps = detached;
        await route.fulfill({response, json: body});
    });
    await page.locator('#reviewWorkspace').click();
    await expect(page.locator('#runPreview')).toBeVisible();
    expect(Number.isInteger(served.parallel) && typeof served.detached === 'boolean').toBe(true);
    // The review states how the hosts run; the run no longer works one host at a time.
    await expect(page.locator('#automationPreviewContent .automation-host-order')).toContainText('Up to 4 hosts run at the same time');
    await expect(page.locator('#runPreview')).not.toContainText('one at a time');
    const warning = page.locator('#automationPreviewContent .automation-self-host-warning');
    await expect(warning).toBeVisible();
    await expect(warning).toContainText(`Runs WebSSH: ${name}`);
    await expect(warning).toContainText('runs last');
    await expect(warning).toContainText('collected after the restart');
    await expect(page.locator('#automationPreviewContent li').first()).toContainText('runs WebSSH');
    await page.locator('#closePreview').click();
    // Without detached steps the review does not promise that the step survives.
    detached = false;
    await page.locator('#reviewWorkspace').click();
    await expect(warning).toContainText('a step that restarts WebSSH is interrupted');
    await expect(warning).not.toContainText('collected after the restart');
    await page.locator('#closePreview').click();
    marked = false;
    await page.locator('#reviewWorkspace').click();
    await expect(page.locator('#runPreview')).toBeVisible();
    await expect(page.locator('#automationPreviewContent .automation-self-host-warning')).toHaveCount(0);
});

// Hosts of one run work in parallel: each shows its own state; a step
// collected after a restart says so.
test('run view shows parallel hosts and a recovered step', async ({page}) => {
    const step = (status, extra = {}) => ({name:'Upgrade', status, exit_code:status === 'succeeded' ? 0 : null, duration:1,
        reason:null, stdout:'', stderr:'', output_truncated:false, execution:'systemd', ...extra});
    const target = (name, status, steps) => ({id:name, name, host:name + '.example', port:22, username:'ops', group:null, status, reason:null, steps});
    const runs = [{id:'parallel-run', runbook_id:'b1', name:'Apt upgrade', status:'running', created_at:new Date().toISOString(), targets:[
        target('alpha', 'running', [step('running')]),
        target('beta', 'running', [step('running')]),
        target('gamma', 'succeeded', [step('succeeded', {stdout:'done\n', recovered:true})]),
        {...target('delta', 'queued', [step('queued')]), waiting_for_session:true},
        target('epsilon', 'cancelled', [step('cancelled', {exit_code:143, reason:'cancelled', execution:'setsid'})]),
    ]}];
    await page.route('**/api/automation/runs', route => route.fulfill({json:{runs}}));
    await login(page, 'e2e_admin', {workspace:false});
    await page.goto('/automation');
    await page.locator('[data-auto-tab="runs"]').click();
    const run = page.locator('.automation-run').first();
    await expect(run).toBeVisible();
    await expect(run.locator('.automation-run-target[data-state="running"]')).toHaveCount(2);
    await expect(run.locator('.automation-run-target[data-state="queued"]')).toHaveCount(1);
    await expect(run.locator('.automation-run-target').nth(3)).toContainText('Waiting for a free SSH session');
    const recovered = run.locator('.automation-run-target').nth(2).locator('.automation-run-recovered');
    await run.locator('.automation-run-target').nth(2).locator('.automation-run-diagnostic > summary').click();
    await expect(recovered).toBeVisible();
    await expect(recovered).toContainText('collected after WebSSH restarted');
    await expect(run.locator('.automation-run-target').nth(0).locator('.automation-run-recovered')).toBeHidden();
    // A step the host ended on a cancel has a known end.
    const ended = run.locator('.automation-run-target').nth(4);
    await ended.locator('.automation-run-diagnostic > summary').click();
    await expect(ended.locator('.automation-run-output')).toContainText('the host ended the command');
});

// After a restart, a run whose detached step may still run on its host
// keeps Stop; the cancel reaches the host at the next collection.
test('run with a step still on its host after a restart can be stopped', async ({page}) => {
    const step = {name:'Upgrade', status:'unknown', exit_code:null, duration:1, reason:'run_interrupted', stdout:'', stderr:'',
        output_truncated:false, execution:'systemd'};
    const target = {id:'alpha', name:'alpha', host:'alpha.example', port:22, username:'ops', group:null, status:'unknown', reason:null, steps:[step]};
    const finished = {id:'done-run', runbook_id:'b1', name:'Done', status:'unknown', created_at:new Date().toISOString(), finished_at:new Date().toISOString(),
        targets:[target]};
    // The server marks the run whose step still has an open job on its host; an outcome without one offers no Stop.
    const runs = [{id:'open-run', runbook_id:'b1', name:'Apt upgrade', status:'unknown', created_at:new Date().toISOString(),
        finished_at:new Date().toISOString(), targets:[target], stoppable:true}, finished];
    let cancelled = '';
    await page.route('**/api/automation/runs', route => route.fulfill({json:{runs}}));
    await page.route('**/api/automation/runs/*/cancel', route => {
        cancelled = route.request().url();
        return route.fulfill({json:{ok:true}});
    });
    await login(page, 'e2e_admin', {workspace:false});
    await page.goto('/automation');
    await page.locator('[data-auto-tab="runs"]').click();
    // The newest card starts open.
    const open = page.locator('.automation-run').first();
    const stop = open.locator('[data-result-key="cancel"]');
    await expect(stop).toBeVisible();
    await stop.click();
    await expect.poll(() => cancelled).toContain('/api/automation/runs/open-run/cancel');
    // Deleted, the step would run on unseen: the run is deleted only after Stop.
    await expect(open.locator('.automation-run-delete')).toBeHidden();
    await expect(open.locator('[data-result-key="onHost"]')).toContainText('Stop it before you delete the run');
    const done = page.locator('.automation-run').nth(1);
    await done.locator('summary').first().click();
    await expect(done.locator('[data-result-key="summary"] strong')).toBeVisible();
    await expect(done.locator('[data-result-key="cancel"]')).toBeHidden();
    await expect(done.locator('.automation-run-delete')).toBeVisible();
    await expect(done.locator('[data-result-key="onHost"]')).toBeHidden();
});

// A run interrupted by a restart of WebSSH says so instead of reading as
// cancelled, and a host whose collection sign-in was refused needs
// attention.
test('run view explains a restart and a refused collection', async ({page}) => {
    const step = (status, extra = {}) => ({name:'Upgrade', status, exit_code:status === 'succeeded' ? 0 : null, duration:1,
        reason:null, stdout:'', stderr:'', output_truncated:false, ...extra});
    const target = (name, status, reason, steps, extra = {}) => ({id:name, name, host:name + '.example', port:22, username:'ops', group:null,
        status, reason, steps, ...extra});
    const runs = [{id:'restart-run', runbook_id:'b1', name:'Apt upgrade', status:'unknown', created_at:new Date().toISOString(),
        finished_at:new Date().toISOString(), stoppable:true, targets:[
            target('alpha', 'unknown', 'run_interrupted', [step('succeeded', {recovered:true, execution:'setsid'}), step('skipped')]),
            target('beta', 'unknown', null, [step('unknown', {reason:'channel_lost', execution:'setsid'})], {collection_attention:'authentication_failed'}),
        ]}];
    await page.route('**/api/automation/runs', route => route.fulfill({json:{runs}}));
    await login(page, 'e2e_admin', {workspace:false});
    await page.goto('/automation');
    await page.locator('[data-auto-tab="runs"]').click();
    const run = page.locator('.automation-run').first();
    await expect(run.locator('.automation-run-target').nth(0).locator('> [data-result-key="reason"]')).toContainText('WebSSH restarted during this run');
    const refused = run.locator('.automation-run-target').nth(1).locator('> [data-result-key="reason"]');
    await expect(refused).toContainText('Needs attention');
    await expect(refused).toContainText('SSH authentication failed');
});

// With stop on error, the review says that the first host runs alone.
test('review names the canary of stop on error', async ({page}) => {
    await login(page, 'e2e_user', {workspace:false});
    await page.goto('/automation');
    await page.locator('#newRunbook').click();
    await page.locator('#runbookName').fill('Canary');
    await page.locator('[data-field=name]').fill('Identity');
    await page.locator('#automationStepDetail textarea').fill('id');
    await page.locator('[data-workspace-view=targets]').click();
    await page.locator('#targetGroups').getByLabel('Automation lab (1)', {exact:true}).check();
    await page.route('**/api/automation/preview', async route => {
        const response = await route.fetch();
        const body = await response.json();
        body.max_parallel_hosts = 4;
        body.targets = [body.targets[0], {...body.targets[0], id:'second', name:'second'}];
        await route.fulfill({response, json: body});
    });
    await page.locator('#reviewWorkspace').click();
    await expect(page.locator('#automationPreviewContent .automation-host-order')).toContainText('the first host runs on its own');
    await expect(page.locator('#automationPreviewContent .automation-host-order')).toContainText('up to 4 at the same time');
});
