const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, reviewScreenshot} = require('./helpers');

async function setup(page, {enabled = true, password = false} = {}) {
    const calls = [];
    await page.route('**/api/server-operations/**', async route => {
        const request = route.request();
        const endpoint = new URL(request.url()).pathname.split('/').at(-1);
        const body = request.method() === 'POST' ? request.postDataJSON() : {};
        calls.push({endpoint, body});
        let result;
        if (endpoint === 'ops') result = {mutations_enabled: enabled};
        else if (endpoint === 'read') result = {
            status: 'completed', output: body.action === 'container.inspect'
                ? JSON.stringify({id: 'a'.repeat(64), name: '/database', state: 'running'})
                : body.action === 'process.inspect' ? JSON.stringify({pid: body.target.pid, command: 'worker', start_time: '12345'})
                : 'Server output', error_output: '',
            processes: body.action === 'process.list' ? Array.from({length: 141}, (_, index) => ({
                pid: index + 1, user: 'root', command: index === 122 ? 'worker' : `task-${index + 1}`,
                cpu: '12.0', memory: '0.1'
            })) : undefined
        };
        else if (endpoint === 'intents') result = {
            intent: 'server-intent', command: 'systemctl reboot', action: body.action,
            confirmation: body.action === 'system.reboot' ? 'example.test' : ''
        };
        else result = {status: 'requested', output: '', error_output: ''};
        await route.fulfill({json: result});
    });
    await page.route('**/api/account/step-up/**', async route => {
        const endpoint = new URL(route.request().url()).pathname.split('/').at(-1);
        calls.push({endpoint: `auth-${endpoint}`});
        await route.fulfill({json: password && endpoint === 'intents'
            ? {intent: 'account-intent', methods: ['password'], preferred_method: 'password'}
            : {grant: 'verified-grant'}});
    });
    await login(page);
    await page.evaluate(() => {
        SessionManager.sessions.ops = {connected: true, host: 'example.test', port: 22, username: 'deploy'};
        SessionManager.activeSessionId = 'ops';
        const model = window.SessionDiagnosticsModule.buildViewModel({
            sessionId: 'ops', status: 'ready', cpuPercent: 12,
            stats: {os_name: 'Linux', memory: {used_kib: 380, total_kib: 1000, available_kib: 620},
                processes: {total: 25, top_cpu: [{pid: '123', command: 'worker', user: 'deploy', cpu_percent: 12}], top_memory: []}}
        }, SessionManager.sessions.ops, {
            sessionId: 'ops', status: 'ready', inventory: {
                systemd: {total: 2, active: 1, failed: 1, services: [{unit: 'sshd.service', active: 'active', description: 'Secure shell'}, {unit: 'backup.service', active: 'failed', description: 'Backup'}]},
                docker: {total: 2, running: 1, containers: [{name: 'database', status: 'Up 2 hours'}, {name: 'cache', status: 'Exited'}]}
            }
        });
        window.ServerOperations.updateSnapshot('ops', SessionManager.sessions.ops, model);
    });
    return calls;
}

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test('reboot requires typed host, explicit confirmation and reports only requested', async ({page}) => {
    const calls = await setup(page);
    await page.evaluate(() => window.ServerOperations.open('ops', 'system'));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await dialog.getByRole('button', {name: /^reboot$/i}).click();
    const confirm = dialog.getByRole('button', {name: 'Confirm and execute'});
    await expect(confirm).toBeDisabled();
    await expect(dialog.locator('.server-management-review pre')).toContainText('systemctl reboot');
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(0);
    await dialog.getByLabel(/Type the host/).fill('example.test');
    await confirm.click();
    await expect(dialog.getByRole('status')).toContainText('Reboot requested');
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(1);
});

test('switching sessions during reauthentication cannot execute', async ({page}) => {
    const calls = await setup(page, {password: true});
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await dialog.getByRole('button', {name: /^restart$/i}).click();
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    await expect(dialog.getByLabel('Confirm with your WebSSH sign-in method')).toBeVisible();
    await page.evaluate(() => {
        SessionManager.activeSessionId = 'other';
        window.dispatchEvent(new CustomEvent('session-workspace-change'));
    });
    await expect(dialog.getByRole('status')).toContainText('active session changed');
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(0);
});

test('container actions use resolved immutable IDs and disabled deployments remain read-only', async ({page}) => {
    const calls = await setup(page);
    await page.evaluate(() => window.ServerOperations.open('ops', 'container', {name: 'database'}));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await dialog.getByRole('button', {name: /^stop$/i}).click();
    expect(calls.find(call => call.endpoint === 'intents').body.target).toEqual({container: 'a'.repeat(64)});
    await dialog.getByRole('button', {name: 'Close', exact: true}).click();
    await page.route('**/api/server-operations/ops', route => route.fulfill({json: {mutations_enabled: false}}));
    await page.evaluate(() => window.ServerOperations.open('ops', 'system'));
    await expect(dialog.getByText(/mutations are disabled/)).toBeVisible();
    await expect(dialog.getByRole('button', {name: /^reboot$/i})).toHaveCount(0);
});

test('stopping a container names what the last reading knows to depend on it', async ({page}) => {
    await setup(page);
    await page.evaluate(() => { window.ServerOperations.open('ops', 'container', {name: 'database'}); });
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    const impact = dialog.locator('.server-operation-impact');
    // Without a reading nothing is claimed.
    await dialog.getByRole('button', {name: /^stop$/i}).click();
    await expect(dialog.getByRole('button', {name: /confirm and execute/i})).toBeVisible();
    await expect(impact).toHaveCount(0);
    await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
    await page.evaluate(async () => {
        const id = `c:${'a'.repeat(12)}`;
        const names = Array.from({length: 8}, (_, index) => `site-${index}.lab.test`);
        const map = {nodes: [{id, kind: 'container', name: 'database', state: 'running'}, {id: 'c:bbbbbbbbbbbb', kind: 'container', name: '$& <b>app</b>', state: 'running'},
            {id: 'w:nginx', kind: 'webserver', name: 'nginx', proxy: 'nginx'}],
        links: [{from: 'c:bbbbbbbbbbbb', to: id, kind: 'depends'}],
        routes: names.map((domain, index) => ({id: `r${index}`, proxy: 'w:nginx', kind: 'forward', domain, path: '/', to: id})).concat({id: 'open', proxy: 'w:nginx', kind: 'forward', domain: 'open.lab.test', path: '/', reason: 'variable'}), sources: [{kind: 'ports', status: 'ok'}]};
        const original = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, payload, ...rest) => (event === 'request_service_map' ? (rest[0]({success: true, map}), window.socket) : original(event, payload, ...rest));
        await window.ServiceMap.read('ops');
    });
    await dialog.getByRole('button', {name: /^stop$/i}).click();
    await expect(impact).toHaveCount(3);
    await expect(impact.first()).toHaveText(/^At least affected according to the X-ray view: site-0\.lab\.test, .*, \+2 more$/);
    await expect(impact.nth(1)).toHaveText('Probably affected according to the X-ray view: $& <b>app</b>');
    await expect(impact.last()).toHaveText('Entries of the web server whose target is unclear, so they may be affected too: 1');
    await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
    await dialog.getByRole('button', {name: /^start$/i}).click();
    await expect(dialog.getByRole('button', {name: /confirm and execute/i})).toBeVisible();
    await expect(impact).toHaveCount(0);
});

test('lost execute response reports unknown outcome without retrying', async ({page}) => {
    await setup(page);
    let executions = 0;
    await page.route('**/api/server-operations/execute', async route => {
        executions++;
        await route.abort('failed');
    });
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await dialog.getByRole('button', {name: /^restart$/i}).click();
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    await expect(dialog.getByRole('status')).toContainText('outcome is unknown');
    expect(executions).toBe(1);
});

test('dispatch disables cancellation and preserves the eventual result', async ({page}) => {
    await setup(page);
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    await page.route('**/api/server-operations/execute', async route => {
        await gate;
        await route.fulfill({json: {status: 'completed', output: 'done', error_output: ''}});
    });
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await dialog.getByRole('button', {name: /^restart$/i}).click();
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    await expect(dialog.getByRole('button', {name: 'Cancel', exact: true})).toBeDisabled();
    release();
    await expect(dialog.getByRole('status')).toContainText('command completed');
});

test('sudo cannot invalidate a pending inspection', async ({page}) => {
    await setup(page);
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    await page.route('**/api/server-operations/read', async route => {
        await gate;
        await route.fulfill({json: {status: 'completed', output: 'ready', error_output: ''}});
    });
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await expect(dialog.getByRole('checkbox')).toBeDisabled();
    release();
    await expect(dialog.getByRole('checkbox')).toBeEnabled();
    await expect(dialog.getByRole('button', {name: /^restart$/i})).toBeVisible();
});

test('workspace opens on metrics, searches inventories and retains read-only navigation on small screens', async ({page}, testInfo) => {
    const calls = await setup(page, {enabled: false});
    await page.evaluate(() => window.ServerOperations.open('ops', 'system'));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await expect(dialog.locator('.server-management-card').getByText('12.0%', {exact: true})).toBeVisible();
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('overview.png')});
    expect(calls.filter(call => call.endpoint === 'read')).toHaveLength(0);
    await dialog.getByRole('tab', {name: 'Services', exact: true}).click();
    await dialog.getByRole('searchbox').fill('backup');
    await expect(dialog.getByRole('button', {name: /backup.service/})).toBeVisible();
    await expect(dialog.getByRole('button', {name: /sshd.service/})).toHaveCount(0);
    await dialog.getByRole('button', {name: /backup.service/}).click();
    await expect(dialog.getByRole('heading', {name: 'backup.service'})).toBeVisible();
    await expect(dialog.getByRole('button', {name: /^restart$/i})).toHaveCount(0);
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('services.png')});
    await dialog.getByRole('tab', {name: 'Containers', exact: true}).click();
    await expect(dialog.getByRole('button', {name: /database/})).toBeVisible();
    await dialog.getByRole('button', {name: /database/}).click();
    await expect(dialog.getByText('Immutable ID', {exact: true})).toBeVisible();
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('container.png')});
    await page.setViewportSize({width: 390, height: 844});
    await dialog.getByRole('button', {name: /database/}).click();
    await expect(dialog.getByRole('button', {name: 'Logs', exact: true})).toBeVisible();
    expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('mobile.png')});
    await dialog.getByRole('tab', {name: 'Processes', exact: true}).click();
    await expect(dialog.getByRole('button', {name: /123.*worker/})).toBeVisible();
});

test('changing selected resource invalidates an unexecuted confirmation', async ({page}) => {
    const calls = await setup(page);
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await dialog.getByRole('button', {name: /^restart$/i}).click();
    await expect(dialog.getByRole('button', {name: 'Confirm and execute'})).toBeVisible();
    await dialog.getByRole('button', {name: /backup.service/}).click();
    await expect(dialog.getByRole('button', {name: 'Confirm and execute'})).toHaveCount(0);
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(0);
});

test('resource tabs support roving keyboard navigation and label their panel', async ({page}) => {
    await setup(page, {enabled: false});
    await page.evaluate(() => window.ServerOperations.open('ops', 'system'));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    const overview = dialog.getByRole('tab', {name: 'Overview', exact: true});
    await expect(dialog.getByRole('checkbox')).toBeHidden();
    await overview.focus();
    await overview.press('ArrowRight');
    const services = dialog.getByRole('tab', {name: 'Services', exact: true});
    await expect(services).toBeFocused();
    await expect(services).toHaveAttribute('aria-selected', 'true');
    await expect(overview).toHaveAttribute('tabindex', '-1');
    await expect(dialog.getByRole('tabpanel', {name: 'Services', exact: true})).toBeVisible();
    const resource = dialog.getByRole('button', {name: /sshd.service/});
    await resource.focus();
    await resource.press('Enter');
    await expect(dialog.getByRole('heading', {name: 'sshd.service', exact: true})).toBeFocused();
    await expect(dialog.getByRole('status')).toContainText('Read complete');
    await expect(dialog.getByRole('heading', {name: 'sshd.service', exact: true})).toBeFocused();
    await services.focus();
    await services.press('End');
    const processes = dialog.getByRole('tab', {name: 'Processes', exact: true});
    await expect(processes).toBeFocused();
    await processes.press('ArrowRight');
    await expect(overview).toBeFocused();
    await overview.press('ArrowLeft');
    await expect(processes).toBeFocused();
    await processes.press('Home');
    await expect(overview).toBeFocused();
});

test('inventory entry has no implicit read and sorts services and containers by actionable state', async ({page}) => {
    const calls = await setup(page);
    await page.evaluate(() => window.ServerOperations.open('ops', 'service'));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await expect(dialog.locator('.server-management-row strong')).toHaveText(['backup.service', 'sshd.service']);
    await expect(dialog.locator('.server-management-detail h3')).toHaveText('Services');
    expect(calls.filter(call => call.endpoint === 'read')).toHaveLength(0);
    await dialog.getByRole('tab', {name: 'Containers', exact: true}).click();
    await expect(dialog.locator('.server-management-row strong')).toHaveText(['database', 'cache']);
    await dialog.getByRole('tab', {name: 'Processes', exact: true}).click();
    await expect(dialog.locator('.server-management-row')).toHaveCount(141);
    await expect(dialog.locator('.server-management-row').first()).toBeDisabled();
    await dialog.getByRole('searchbox').fill('worker');
    await expect(dialog.locator('.server-management-row small')).toHaveText(['CPU: 12.0% · Memory: 0.1%']);
    await dialog.locator('.server-management-row').click();
    await expect(dialog.locator('.server-management-facts')).toContainText('12345');
    expect(calls.find(call => call.body.action === 'process.inspect').body.target).toEqual({pid: 123});
    await expect(dialog.locator('.server-management-row')).toHaveAttribute('aria-pressed', 'true');
});


test('overview resource navigation preserves filters and separates inspection from execution', async ({page}, testInfo) => {
    const calls = await setup(page);
    await page.evaluate(() => window.ServerOperations.open('ops', 'system'));
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await expect(dialog.locator('.server-management-resource-count')).toHaveText(['2', '2', '25']);
    await expect(dialog.getByRole('button', {name: 'Reboot', exact: true})).toBeVisible();
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('overview.png')});
    await dialog.locator('.server-management-resources').getByRole('button', {name: 'Services', exact: true}).click();
    await expect(dialog.getByRole('checkbox')).toBeHidden();
    await dialog.getByRole('searchbox').fill('backup');
    await dialog.getByRole('combobox', {name: 'Filter by status'}).selectOption('failed');
    await dialog.locator('.server-management-row').click();
    await expect(dialog.getByRole('status')).toContainText('Read complete');
    await expect(dialog.getByRole('searchbox')).toHaveValue('backup');
    await expect(dialog.getByRole('combobox', {name: 'Filter by status'})).toHaveValue('failed');
    await expect(dialog.locator('.server-management-output')).toContainText('Server output');
    await expect(dialog.locator('.server-management-facts')).toContainText('failed');
    expect(calls.filter(call => ['execute', 'intents'].includes(call.endpoint))).toHaveLength(0);
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('service-detail.png')});
    const tabs = dialog.getByRole('tablist');
    await expect(tabs).toHaveAttribute('aria-orientation', 'vertical');
    await dialog.getByRole('tab', {name: 'Services', exact: true}).focus();
    await page.keyboard.press('ArrowDown');
    await expect(dialog.getByRole('tab', {name: 'Containers', exact: true})).toBeFocused();
    await page.setViewportSize({width: 390, height: 844});
    await expect(tabs).toHaveAttribute('aria-orientation', 'horizontal');
    expect(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
    await reviewScreenshot(dialog, {animations: 'disabled', path: testInfo.outputPath('mobile.png')});
    await dialog.locator('.close').click();
    await page.setViewportSize({width: 320, height: 844});
    await page.evaluate(async () => {
        await window.i18n.setLanguage('de');
        window.ServerOperations.open('ops', 'system');
    });
    const german = page.locator('.server-management');
    await expect(german.locator('.server-management-resources')).toContainText('Dienste');
    expect(await german.locator('.server-management-main').evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
    await reviewScreenshot(german, {animations: 'disabled', path: testInfo.outputPath('german-320.png')});
});


test('action review is visible above long logs and receives focus without executing', async ({page}) => {
    const calls = await setup(page);
    await page.route('**/api/server-operations/read', route => route.fulfill({json: {
        status: 'completed', output: Array.from({length: 100}, (_, i) => `Log record ${100 - i}`).join('\n'), error_output: ''
    }}));
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.locator('.server-management');
    await expect(dialog.getByRole('status')).toContainText('Read complete');
    await dialog.getByRole('button', {name: 'Restart', exact: true}).click();
    const review = dialog.locator('.server-management-review');
    await expect(review).toBeFocused();
    expect(await review.evaluate(node => {
        const box = node.getBoundingClientRect();
        const main = node.closest('.server-management-main').getBoundingClientRect();
        const output = node.parentElement.querySelector('.server-management-output').getBoundingClientRect();
        return box.top >= main.top && box.bottom <= main.bottom && box.bottom < output.top;
    })).toBe(true);
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(0);
    await review.getByRole('button', {name: 'Cancel', exact: true}).click();
});


test('cancelling pending authentication prevents a late credential prompt', async ({page}) => {
    const calls = await setup(page);
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    let requested = false;
    await page.route('**/api/account/step-up/intents', async route => {
        requested = true;
        await gate;
        await route.fulfill({json: {intent: 'delayed', methods: ['password'], preferred_method: 'password'}});
    });
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.locator('.server-management');
    await dialog.getByRole('button', {name: 'Restart', exact: true}).click();
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    await expect.poll(() => requested).toBe(true);
    await dialog.locator('.server-management-review').getByRole('button', {name: 'Cancel', exact: true}).click();
    await expect(dialog.getByRole('tab', {name: 'Containers', exact: true})).toBeEnabled();
    release();
    await dialog.getByRole('tab', {name: 'Containers', exact: true}).click();
    await expect(dialog.locator('input[type="password"]')).toHaveCount(0);
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(0);
});

test('cancelling external authentication closes its popup and stops polling', async ({page}) => {
    const calls = await setup(page);
    await page.evaluate(() => {
        window.__providerOpened = false;
        window.__providerClosed = false;
        window.open = () => {
            window.__providerOpened = true;
            return {location: {replace() {}}, close() { window.__providerClosed = true; }};
        };
    });
    let polls = 0;
    await page.route('**/api/account/step-up/intents', route => route.fulfill({json: {
        intent: 'external', methods: ['oidc'], preferred_method: 'oidc'
    }}));
    await page.route('**/api/account/step-up/oidc/start', route => route.fulfill({json: {authorization_url: '/test-provider'}}));
    await page.route('**/api/account/step-up/status', route => {
        polls++;
        return route.fulfill({json: {status: 'pending'}});
    });
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.locator('.server-management');
    await dialog.getByRole('button', {name: 'Restart', exact: true}).click();
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    await expect.poll(() => page.evaluate(() => window.__providerOpened)).toBe(true);
    await dialog.locator('.server-management-review').getByRole('button', {name: 'Cancel', exact: true}).click();
    await expect(dialog.getByRole('tab', {name: 'Services', exact: true})).toBeEnabled();
    expect(await page.evaluate(() => window.__providerClosed)).toBe(true);
    const pollsAtCancel = polls;
    await page.waitForTimeout(1100);
    expect(polls).toBe(pollsAtCancel);
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(0);
});

test('the provider window of external authentication cannot reach this page', async ({page}) => {
    await setup(page);
    await page.route('**/api/account/step-up/intents', route => route.fulfill({json: {
        intent: 'external', methods: ['oidc'], preferred_method: 'oidc'
    }}));
    await page.route('**/api/account/step-up/oidc/start', route => route.fulfill({json: {authorization_url: '/test-provider?state=x'}}));
    await page.route('**/test-provider?state=x', route => route.fulfill({contentType: 'text/html', body: '<title>Provider</title>'}));
    await page.route('**/api/account/step-up/status', route => route.fulfill({json: {status: 'pending'}}));
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.locator('.server-management');
    await dialog.getByRole('button', {name: 'Restart', exact: true}).click();
    const opened = page.waitForEvent('popup');
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    const popup = await opened;
    await expect.poll(() => popup.url()).toContain('/test-provider?state=x');
    expect(await popup.evaluate(() => window.opener)).toBeNull();
    await dialog.locator('.server-management-review').getByRole('button', {name: 'Cancel', exact: true}).click();
    await expect.poll(() => popup.isClosed()).toBe(true);
});

test('passkey reauthentication decodes the options and posts the encoded assertion', async ({page}) => {
    const calls = await setup(page);
    const verified = [];
    await page.route('**/api/account/step-up/**', async route => {
        const endpoint = new URL(route.request().url()).pathname.split('/').slice(-2).join('/');
        if (endpoint.endsWith('/intents')) {
            await route.fulfill({json: {intent: 'passkey-intent', methods: ['passkey'], preferred_method: 'passkey'}});
        } else if (endpoint === 'passkey/options') {
            await route.fulfill({json: {
                challenge: '-_8AAT4_PzA', rpId: 'example.test', timeout: 60000, userVerification: 'preferred',
                allowCredentials: [{type: 'public-key', id: 'AQIDBA', transports: ['internal']}]
            }});
        } else if (endpoint === 'passkey/verify') {
            verified.push(route.request().postDataJSON());
            await route.fulfill({json: {grant: 'passkey-grant'}});
        } else {
            await route.fulfill({status: 404, json: {error: 'unexpected'}});
        }
    });
    await page.evaluate(() => {
        window.__passkeyRequests = [];
        const buffer = values => new Uint8Array(values).buffer;
        Object.defineProperty(navigator.credentials, 'get', {configurable: true, value: async request => {
            const publicKey = request.publicKey;
            window.__passkeyRequests.push({
                aborts: request.signal instanceof AbortSignal,
                challenge: publicKey.challenge instanceof Uint8Array ? Array.from(publicKey.challenge) : null,
                ids: publicKey.allowCredentials.map(item => Array.from(item.id)),
                rpId: publicKey.rpId
            });
            return {
                id: '-_8AAT4_', type: 'public-key', authenticatorAttachment: 'platform',
                rawId: buffer([0xfb, 0xff, 0x00, 0x01, 0x3e, 0x3f]),
                getClientExtensionResults: () => ({}),
                response: {
                    clientDataJSON: buffer([0x7b, 0x7d]),
                    authenticatorData: buffer([0xff, 0xfe, 0xfd, 0x80]),
                    signature: buffer([0x00, 0x3e]),
                    userHandle: null
                }
            };
        }});
    });
    const execute = page.waitForRequest(request => request.url().endsWith('/api/server-operations/execute'));
    await page.evaluate(() => window.ServerOperations.open('ops', 'service', {unit: 'sshd.service'}));
    const dialog = page.locator('.server-management');
    await dialog.getByRole('button', {name: 'Restart', exact: true}).click();
    await dialog.getByRole('button', {name: 'Confirm and execute'}).click();
    expect((await execute).headers()['x-webssh-step-up']).toBe('passkey-grant');
    expect(await page.evaluate(() => window.__passkeyRequests)).toEqual([{
        aborts: true, challenge: [251, 255, 0, 1, 62, 63, 63, 48], ids: [[1, 2, 3, 4]], rpId: 'example.test'
    }]);
    expect(verified).toEqual([{intent: 'passkey-intent', credential: {
        id: '-_8AAT4_', rawId: '-_8AAT4_', type: 'public-key', authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {clientDataJSON: 'e30', authenticatorData: '__79gA', signature: 'AD4', userHandle: null}
    }}]);
    expect(calls.filter(call => call.endpoint === 'execute')).toHaveLength(1);
});
