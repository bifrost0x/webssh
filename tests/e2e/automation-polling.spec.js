const {test, expect} = require('playwright/test');
const {login, openWorkspace} = require('./helpers');

// Polling follows what is visible: fast only while a run is active, slowly in
// the overview, and workflow state only while automation is open.
test('automation polls only what is visible and speeds up while a run is active', async ({page}) => {
    // About two minutes of page time are simulated tick by tick.
    test.slow();
    await page.clock.install();
    // The page counts each automation request until it has read the answer and
    // run the code that follows, which also stamps the time of the refresh. A
    // macrotask runs only after that code, so a chained request is counted
    // before the one it follows is done.
    await page.addInitScript(() => {
        window.automationRequestsOpen = 0;
        const done = () => {
            const channel = new MessageChannel();
            channel.port1.onmessage = () => { window.automationRequestsOpen -= 1; };
            channel.port2.postMessage(null);
        };
        const send = window.fetch;
        window.fetch = async (input, init) => {
            if (!String(input?.url ?? input).includes('/api/automation/')) return send(input, init);
            window.automationRequestsOpen += 1;
            let response;
            try { response = await send(input, init); } catch (error) { done(); throw error; }
            const read = response.json.bind(response);
            response.json = () => read().finally(done);
            return response;
        };
    });
    const calls = {state: 0, runs: 0};
    let status = 'succeeded';
    await page.route('**/api/automation/state', route => { calls.state += 1; return route.fulfill({json: {enabled: true, runbooks: [], profiles: []}}); });
    await page.route('**/api/automation/schedules', route => route.fulfill({json: {schedules: []}}));
    await page.route('**/api/automation/runs', route => {
        calls.runs += 1;
        return route.fulfill({json: {runs: [{id: 'r1', name: 'Nightly check', status, created_at: new Date().toISOString(), targets: []}]}});
    });
    const reset = () => { calls.state = 0; calls.runs = 0; };
    // Advance the page clock in steps well below the polling tick and let the
    // page read every answer before the next step. The state is stamped when
    // its answer is read, at the end of the step that sent it, so a step
    // longer than the drift allowance of a quarter tick would push the next
    // refresh by a whole tick.
    const advance = async milliseconds => {
        for (let elapsed = 0; elapsed < milliseconds; elapsed += 500) {
            await page.clock.runFor(Math.min(500, milliseconds - elapsed));
            await expect.poll(() => page.evaluate(() => window.automationRequestsOpen)).toBe(0);
        }
    };

    await login(page, 'e2e_admin', {workspace: false});
    await expect(page.locator('#odActivity')).toContainText('Nightly check');
    // From here only the test moves the clock, so time a slow runner takes to
    // answer does not count towards the stamp either.
    await page.clock.pauseAt(new Date(Date.now() + 1000));

    // Overview without an active run: runs every 30 seconds, no workflow state.
    reset();
    await advance(61_000);
    expect(calls.state).toBe(0);
    expect(calls.runs).toBeGreaterThanOrEqual(1);
    expect(calls.runs).toBeLessThanOrEqual(3);

    // A running run is followed every 3 seconds.
    status = 'running';
    await advance(31_000);
    reset();
    await advance(15_000);
    expect(calls.runs).toBeGreaterThanOrEqual(4);
    expect(calls.state).toBe(0);

    // Another workspace: nothing is polled, even with an active run.
    await openWorkspace(page);
    await advance(3_000);
    reset();
    await advance(60_000);
    expect(calls).toEqual({state: 0, runs: 0});

    // Returning to the overview refreshes immediately.
    await page.locator('#overviewNavBtn').click();
    await expect.poll(() => calls.runs).toBeGreaterThanOrEqual(1);

    // Automation refreshes its state on entry and then every 15 seconds.
    status = 'succeeded';
    await page.locator('#automationNavBtn').click();
    await expect.poll(() => calls.state).toBeGreaterThanOrEqual(1);
    await advance(3_000);
    reset();
    await advance(31_000);
    expect(calls.state).toBeGreaterThanOrEqual(2);
    expect(calls.state).toBeLessThanOrEqual(3);
});

test('entering automation shows that an administrator disabled it', async ({page}) => {
    let disabled = false;
    await page.route('**/api/automation/state', route => route.fulfill(disabled ? {status: 403, json: {code: 'disabled'}} : {json: {enabled: true, runbooks: [], profiles: []}}));
    await page.route('**/api/automation/runs', route => route.fulfill(disabled ? {status: 403, json: {code: 'disabled'}} : {json: {runs: []}}));
    await page.route('**/api/automation/schedules', route => route.fulfill(disabled ? {status: 403, json: {code: 'disabled'}} : {json: {schedules: []}}));
    await login(page, 'e2e_admin', {workspace: false});
    disabled = true;
    await page.locator('#automationNavBtn').click();
    await expect(page.locator('#automationDisabled')).toBeVisible();
    await expect(page.locator('#automationApp')).toBeHidden();
});

test('the overview notices when an administrator enables automation', async ({page}) => {
    test.slow();
    await page.clock.install();
    let enabled = false;
    let stateCalls = 0;
    const denied = {status: 403, json: {code: 'disabled'}};
    await page.route('**/api/automation/state', route => {
        stateCalls += 1;
        return route.fulfill(enabled ? {json: {enabled: true, runbooks: [], profiles: []}} : denied);
    });
    await page.route('**/api/automation/runs', route => route.fulfill(enabled ? {json: {runs: []}} : denied));
    await page.route('**/api/automation/schedules', route => route.fulfill(enabled ? {json: {schedules: []}} : denied));
    await login(page, 'e2e_admin', {workspace: false});
    await expect(page.locator('#automationApp')).toHaveAttribute('hidden', '');

    enabled = true;
    const before = stateCalls;
    for (let elapsed = 0; elapsed < 63_000; elapsed += 3_000) {
        await page.clock.runFor(3_000);
        await page.waitForTimeout(100);
    }
    await expect.poll(() => stateCalls).toBeGreaterThan(before);
    await expect(page.locator('#automationApp')).not.toHaveAttribute('hidden', '');
});

test('a page that knows automation is off does not request its state on load', async ({page}) => {
    const stateCalls = [];
    await page.route('**/api/automation/state', route => { stateCalls.push(Date.now()); return route.fulfill({status: 403, json: {code: 'disabled'}}); });
    await page.route('**/api/automation/schedules', route => route.fulfill({json: {schedules: []}}));
    await login(page, 'e2e_admin', {workspace: false});
    await page.route(url => new URL(url).pathname === '/', async route => {
        const response = await route.fetch();
        const body = (await response.text()).replaceAll('data-automation-enabled="true"', 'data-automation-enabled="false"');
        await route.fulfill({response, body});
    });
    await page.reload();
    await expect(page.locator('main[data-native-automation]')).toHaveAttribute('data-automation-enabled', 'false');
    stateCalls.length = 0;
    await page.reload();
    await page.waitForTimeout(4000);
    expect(stateCalls).toHaveLength(0);
    await page.locator('#automationNavBtn').click();
    await expect(page.locator('#automationDisabled')).toBeVisible();
});
