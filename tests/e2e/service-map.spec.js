const {test, expect} = require('playwright/test');
const {login, openView, csrfToken, THEMES, withoutTransitions, reviewScreenshot} = require('./helpers');

const docker = require('../js/fixtures/service-map/docker-01.json');
const guest = require('../js/fixtures/service-map/web-01-guest.json');
const apache = require('../js/fixtures/service-map/host-apache.json');
const caddyHost = require('../js/fixtures/service-map/host-caddy.json');

async function setServiceMap(page, on) {
    await page.goto('/settings#integrations');
    const toggle = page.locator('#settingServiceMap');
    await expect(toggle).toBeEnabled();
    if (await toggle.isChecked() === on) return;
    await toggle.setChecked(on);
    await expect(page.locator('#stepUpModal')).toBeVisible();
    await page.locator('#stepUpPassword').fill('browser-password');
    await page.locator('#stepUpSubmit').click();
    await expect(page.locator('#stepUpModal')).toBeHidden();
    await expect.poll(async () => (await (await page.request.get('/admin/api/settings')).json()).service_map_enabled).toBe(on);
}

// The browser suite has no SSH server: the session and the recorded answer
// of a lab server come from here.
async function openWorkspace(page, answer) {
    await page.goto('/');
    await expect.poll(() => page.evaluate(() => Boolean(window.ServiceMap && window.socket && window.ProfileManager?.profilesLoaded))).toBe(true);
    await page.evaluate(reply => {
        window.mapRequests = [];
        window.mapReply = reply;
        const original = window.socket.emit.bind(window.socket);
        window.socket.emit = function (event, payload, ...rest) {
            if (event === 'request_service_map') {
                window.mapRequests.push(payload);
                window.setTimeout(() => rest[0](window.mapReply), window.mapDelay ?? 20);
                return this;
            }
            return String(payload?.session_id).startsWith('map-') ? this : original(event, payload, ...rest);
        };
        const [saved] = window.ProfileManager.profiles;
        SessionManager.createSession({session_id: 'map-one', profile_id: saved.id, host: saved.host, port: saved.port, username: saved.username, jump_host_id: saved.jump_host_id, socks_proxy_id: saved.socks_proxy_id});
        SessionManager.assignSessionToPane('map-one', 0);
    }, answer);
    await openView(page, 'workspaces');
}

// The view on screen, once the ray has passed.
async function show(page, name) {
    await dialog(page).locator(`[data-view="${name}"]`).click();
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
}
// Names that are cut off, and blocks that cover each other.
const faults = page => dialog(page).locator('.sm-stage').evaluate(stage => {
    const cards = [...stage.querySelectorAll('.sm-card')];
    const boxes = cards.map(card => card.getBoundingClientRect());
    const over = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 2 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 2;
    // A name may be higher than its card, so names and dots of the rings are compared as they are drawn.
    const drawn = cards.map(card => [...card.querySelectorAll('.is-dot strong, .is-dot .sm-point')].map(part => part.getBoundingClientRect()));
    const touches = (a, b) => over(boxes[a], boxes[b]) || drawn[a].some(one => drawn[b].some(two => over(one, two)));
    return {covered: cards.filter((card, index) => cards.some((_, other) => other > index && touches(index, other))).map(card => card.dataset.ref),
        cut: cards.map(card => card.querySelector('strong')).filter(name => name.scrollWidth > name.clientWidth + 1 || name.scrollHeight > name.clientHeight + 2).map(name => name.textContent)};
});

const dialog = page => page.locator('.service-map-dialog');
const side = page => dialog(page).locator('.sm-side');
const tile = (page, name) => dialog(page).locator('.sm-card', {hasText: name}).first();

async function overviewLayout(page, value) {
    const response = await page.request.post('/api/account/preferences', {data: {overview_layout: value}, headers: {'X-CSRFToken': await csrfToken(page)}});
    expect(response.ok()).toBe(true);
}

test.beforeEach(({page}) => page.setDefaultTimeout(10_000));
// The other specs of the run see the page as it is by default, with the map.
test.afterEach(async ({page}, testInfo) => {
    if (testInfo.title.startsWith('the map leaves')) await setServiceMap(page, true);
});

test('the map is there by default', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    expect(await page.evaluate(() => typeof window.ServiceMap)).toBe('object');
    await expect(page.locator('#sessionDiagnosticsMapCard')).toHaveCount(1);
    await expect(page.locator('#contextMapBtn')).toHaveCount(1);
});

test('the map leaves the page when an administrator turns it off', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, false);
    await page.goto('/');
    await expect(page.locator('#contextDiagnosticsTab')).toHaveCount(1);
    expect(await page.evaluate(() => window.ServiceMap)).toBeUndefined();
    await expect(page.locator('#sessionDiagnosticsMapCard')).toHaveCount(0);
    await expect(page.locator('#contextMapBtn')).toHaveCount(0);
    await expect(page.locator('.od-map-button')).toHaveCount(0);
});

test('one reading leads from a finding to what depends on it', async ({page}, testInfo) => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1500, height: 900});
    await openWorkspace(page, {success: true, map: docker});
    await page.locator('#contextDiagnosticsTab').click();
    const card = page.locator('#sessionDiagnosticsMapCard');
    await card.click();
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(side(page)).toContainText('Findings: 3');
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
    await reviewScreenshot(page, {path: testInfo.outputPath('map.png')});
    await expect(dialog(page).locator('.sm-zone > h3 > span')).toHaveText(['Directly open', 'Behind the web server', 'Inside the server', 'Data']);
    const zone = name => dialog(page).locator(`.sm-zone.is-${name}`);
    await expect(zone('open')).toContainText('nextcloud-db');
    await expect(zone('open')).toContainText('A firewall in front cannot be seen here');
    await expect(zone('behind')).toContainText('cloud.lab.test');
    await expect(zone('inside')).toContainText('nextcloud-redis');
    await expect(tile(page, 'nextcloud-db')).toContainText('Port 5432 open');
    await expect(tile(page, 'paperless')).toHaveClass(/is-down/);
    expect(await faults(page)).toEqual({covered: [], cut: []});
    // A choice draws its ways between the zones.
    await expect(dialog(page).locator('.sm-line')).toHaveCount(0);
    await tile(page, 'jellyfin').click();
    await expect(dialog(page).locator('.sm-line')).not.toHaveCount(0);
    await tile(page, 'jellyfin').click();
    await expect(dialog(page).locator('.sm-line')).toHaveCount(0);

    await show(page, 'flow');
    await expect(dialog(page).locator('.sm-gate, .sm-card.is-gate')).not.toHaveCount(0);
    expect(await faults(page)).toEqual({covered: [], cut: []});
    await reviewScreenshot(page, {path: testInfo.outputPath('flow.png')});
    const legend = dialog(page).locator('.sm-legend');
    for (const words of ['Target found', 'Target is not running', 'Past the web server', 'Configured start dependency']) await expect(legend).toContainText(words);
    await expect(legend).not.toContainText('Target not assigned');

    // The web server is a container itself; its ports lead to it.
    const web = docker.nodes.find(node => node.proxy).id;
    await expect(dialog(page).locator(`.sm-card[data-ref="ports:${web}"]`)).toContainText('Port 80');

    await side(page).locator('.sm-row', {hasText: 'nextcloud-db'}).click();
    await expect(side(page).locator('.sm-finding')).toContainText('5432');
    await expect(tile(page, 'nextcloud-db')).toHaveAttribute('aria-pressed', 'true');
    await side(page).locator('.sm-what-if').click();
    await expect(side(page).locator('.sm-affected')).toHaveText('cloud.lab.test');
    await expect(side(page)).toContainText('Probably affected');
    await expect(side(page)).not.toContainText('At least affected');
    await expect(tile(page, 'nextcloud-db')).toHaveClass(/is-failed/);
    await expect(tile(page, 'cloud')).toHaveClass(/is-likely/);
    await expect(tile(page, 'jellyfin')).toHaveClass(/is-dim/);
    await expect(legend).toHaveText(/At least affected\s*Probably affected/);
    await side(page).locator('.sm-what-if').click();
    // The choice stays when the view changes.
    await show(page, 'rings');
    await expect(tile(page, 'nextcloud-db')).toHaveAttribute('aria-pressed', 'true');
    await side(page).locator('.sm-back').click();
    expect((await faults(page)).covered).toEqual([]);
    await reviewScreenshot(page, {path: testInfo.outputPath('rings.png')});

    await dialog(page).locator('[data-view="list"]').click();
    await expect(dialog(page).locator('.sm-list')).toContainText('photos.lab.test /share');
    await dialog(page).locator('.sm-only').click();
    await expect(dialog(page).locator('.sm-list')).not.toContainText('photos.lab.test');
    await expect(dialog(page).locator('.sm-list')).toContainText('docs.lab.test');

    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await expect(card).toBeFocused();
    // The result is kept for the session and read again only on request.
    await card.click();
    await expect(side(page)).toContainText('Findings: 3');
    expect(await page.evaluate(() => window.mapRequests)).toEqual([{session_id: 'map-one'}]);
    await dialog(page).locator('.sm-rescan').click();
    await expect.poll(() => page.evaluate(() => window.mapRequests.length)).toBe(2);
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await page.evaluate(() => SessionManager.closeSession('map-one'));
    await expect(dialog(page).locator('.sm-stale')).toContainText('No connection to the server');
    expect(errors).toEqual([]);
});

// The same server when its web server runs on another machine.
function withoutWeb() {
    const map = structuredClone(docker);
    const web = map.nodes.find(node => node.proxy).id;
    map.nodes = map.nodes.filter(node => node.id !== web);
    map.routes = [];
    map.links = map.links.filter(link => link.from !== web && link.to !== web);
    map.ports = map.ports.filter(port => port.node !== web);
    map.findings = map.findings.filter(finding => !finding.route && finding.code !== 'around_webserver');
    map.sources = map.sources.filter(source => ['docker', 'ports'].includes(source.kind));
    return map;
}

test('a server without a web server starts with its open ports', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1600, height: 900});
    const map = withoutWeb();
    const id = name => map.nodes.find(node => node.name === name).id;
    map.ports.push({protocol: 'tcp', address: '127.0.0.1', port: 9090, scope: 'local', node: id('jellyfin')});
    await openWorkspace(page, {success: true, map});
    await page.evaluate(() => window.ServiceMap.open('map-one'));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
    await expect(dialog(page).locator('.sm-zone > h3 > span')).toHaveText(['Directly open', 'Inside the server', 'Data']);
    await expect(dialog(page).locator('.sm-wall.is-gate')).toHaveCount(0);
    await show(page, 'flow');
    await expect(side(page)).toContainText('No web server the map knows was found on this server');
    await reviewScreenshot(page, {path: testInfo.outputPath('ports.png')});
    const port = name => dialog(page).locator(`.sm-card[data-ref="ports:${id(name)}"]`);
    const container = name => dialog(page).locator(`.sm-card[data-ref="node:${id(name)}"]`);
    await expect(port('grafana')).toHaveText('Port 3000');
    await expect(port('nextcloud-db')).toHaveClass(/is-critical/);
    await expect(port('jellyfin')).toHaveCount(0);
    await expect(container('jellyfin')).toContainText('Port 9090 · This server only');
    // The port stands before its container, at the same height.
    const middle = box => box.y + box.height / 2;
    const [before, after] = [await port('grafana').boundingBox(), await container('grafana').boundingBox()];
    expect(Math.abs(middle(before) - middle(after))).toBeLessThan(1);
    expect(after.x).toBeGreaterThan(before.x + before.width);
    await port('grafana').click();
    await expect(container('grafana')).toHaveClass(/is-trail/);
    await expect(side(page).locator('.sm-row')).toHaveText([/3000\/tcp.*All addresses/]);
    await side(page).locator('.sm-chip', {hasText: 'grafana'}).click();
    await expect(container('grafana')).toHaveAttribute('aria-pressed', 'true');
    await expect(port('grafana')).toHaveClass(/is-trail/);

    // Nothing open: no zone and no line for it.
    await page.evaluate(() => { window.mapReply = {success: true, map: {...window.mapReply.map, ports: [], findings: []}}; });
    await dialog(page).locator('.sm-rescan').click();
    await expect(dialog(page).locator('.sm-card[data-ref^="ports:"]')).toHaveCount(0);
    await expect(container('grafana')).toHaveCount(1);
    await show(page, 'zones');
    await expect(dialog(page).locator('.sm-zone > h3 > span')).toHaveText(['Inside the server', 'Data']);
    await dialog(page).locator('[data-view="list"]').click();
    await expect(dialog(page).locator('.sm-ports-film')).toHaveCount(0);
});

test('programs of the server stand on the map with their ports', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1600, height: 900});
    await openWorkspace(page, {success: true, map: apache});
    await page.evaluate(() => window.ServiceMap.open('map-one'));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
    // Nothing is reached through a domain and no data was read, so there is no empty zone.
    await expect(dialog(page).locator('.sm-zone > h3 > span')).toHaveText(['Directly open', 'No way in found']);
    await expect(dialog(page).locator('.sm-zone.is-inside')).toContainText('Not everything could be read');
    await expect(dialog(page).locator('.sm-wall.is-gate')).toContainText('apache2');
    await show(page, 'flow');
    const card = ref => dialog(page).locator(`.sm-card[data-ref="${ref}"]`);
    await expect(card('node:w:apache2')).toHaveCount(1);
    await expect(card('node:w:apache2')).toContainText('Entries not read');
    await expect(card('ports:w:apache2')).toHaveText('Port 80, 443');
    await expect(card('node:u:mariadb')).toContainText('Port 3306 · This server only');
    await expect(dialog(page).locator('.sm-legend')).toContainText('Directly open');
    await expect(dialog(page).locator('.sm-legend')).not.toContainText('Target found');
    await reviewScreenshot(page, {path: testInfo.outputPath('apache.png')});

    await card('node:unknown').click();
    await expect(side(page)).toContainText('does not tell this SSH user which program');
    await expect(side(page).locator('.sm-what-if')).toHaveCount(0);
    await card('node:unknown').click();
    await card('node:w:apache2').click();
    await expect(side(page).locator('.sm-row')).toHaveText([/80\/tcp/, /443\/tcp/]);
    await dialog(page).locator('[data-view="list"]').click();
    await expect(dialog(page).locator('.sm-list .sm-row', {hasText: '3306/tcp'})).toContainText('mariadb');

    // A socket is named by its file and leads to the service that owns it.
    await page.evaluate(map => { window.mapReply = {success: true, map}; }, caddyHost);
    await show(page, 'flow');
    await dialog(page).locator('.sm-rescan').click();
    await expect(card('route:d0')).toHaveText('site.test');
    await expect(side(page).locator('.sm-source', {hasText: 'Caddy'}).locator('strong')).toHaveText('Caddy');
    await expect(card('node:u:board')).toHaveCount(1);
    await expect(card('route:d1').first()).toHaveText('old.test');
    await expect(dialog(page).locator('.sm-card.is-open', {hasText: 'old.sock'})).toHaveAttribute('title', '/run/old/old.sock');
    await expect(dialog(page).locator('.sm-legend')).toContainText('Configured');
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
    await reviewScreenshot(page, {path: testInfo.outputPath('caddy.png')});
});

test('a program WebSSH does not know is shown with the domains of its certificate', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1600, height: 900});
    const open = (port, node, more = {}) => ({protocol: 'tcp', address: '*', port, scope: 'all', node, ...more});
    const map = {nodes: [
        {id: 'u:strange', kind: 'webserver', name: 'strange-gateway', names: ['cloud.example.test', 'office.example.test', '<b>x</b>.test'], cert: {status: 'ok', not_after: 1_900_000_000, issuer: 'Lab CA'}},
        {id: 'a:mysql', kind: 'program', name: 'mysql', account: true}, {id: 'w:httpd', kind: 'webserver', name: 'httpd', proxy: 'httpd'},
        {id: 'unknown', kind: 'unknown', name: ''}, {id: 'u:dns', kind: 'program', name: 'dns'},
        {id: 'u:inner', kind: 'webserver', name: 'inner', names: ['inner.example.test']},
    ], ports: [open(443, 'u:strange'), open(3306, 'a:mysql'), open(80, 'w:httpd', {assumed: true}), open(22, 'unknown'), open(8443, 'unknown'),
        open(53, 'u:dns'), open(53, 'u:dns', {protocol: 'udp'}), open(443, 'u:inner', {scope: 'local', address: '127.0.0.1'}), open(8080, 'w:httpd')], sources: [{kind: 'ports', status: 'ok'}, {kind: 'strange-gateway', node: 'u:strange', status: 'unsupported'}]};
    await openWorkspace(page, {success: true, map});
    await page.evaluate(() => window.ServiceMap.open('map-one'));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await show(page, 'flow');
    const card = ref => dialog(page).locator(`.sm-card[data-ref="${ref}"]`);
    await expect(card('ports:u:strange')).toHaveText('cloud.example.test +2Port 443');
    await expect(card('node:u:strange')).toContainText('Entries not read');
    await expect(card('ports:unknown')).toContainText('Port 22');
    await expect(card('ports:u:dns')).toHaveText('Port 53');
    await expect(card('ports:u:dns')).toHaveAttribute('aria-label', /Ports of dns: Port 53/);
    await expect(card('ports:u:inner')).toHaveCount(0);
    await expect(card('node:u:inner')).toContainText('Port 443 · This server only');
    await expect(card('node:a:mysql')).toContainText('Account');
    await expect(dialog(page).locator('.sm-legend')).toContainText('Assumed');
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
    await reviewScreenshot(page, {path: testInfo.outputPath('unknown.png')});
    await card('ports:u:strange').click();
    await expect(side(page)).toContainText('office.example.test');
    await expect(side(page)).toContainText('<b>x</b>.test');
    await expect(side(page)).toContainText('issued by Lab CA');
    await expect(side(page)).toContainText('The configuration was not read');
    await card('node:a:mysql').click();
    await expect(side(page)).toContainText('Account');
    await expect(side(page).getByRole('button', {name: 'What fails'})).toHaveCount(0);
    await card('node:w:httpd').click();
    await expect(side(page)).toContainText('assumes the only web server it found');
    await dialog(page).getByRole('button', {name: 'List', exact: true}).click();
    const list = dialog(page).locator('.sm-list');
    await expect(list).toContainText('httpd · Assumed');
    await expect(list).toContainText('mysql · Account');
});

test('gaps, failures and hostile names are shown as what they are', async ({page}) => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    const hostile = structuredClone(guest);
    hostile.unstable = true;
    const name = '<img src=x onerror="window.pwned=1">';
    hostile.routes[0].domain = name;
    hostile.nodes[0].name = name;
    await openWorkspace(page, {success: true, map: hostile});
    // Closed and opened again while the server is read: the same reading goes on.
    await page.evaluate(() => { window.mapDelay = 2000; window.ServiceMap.open('map-one'); });
    await expect(dialog(page)).toHaveAttribute('data-state', 'busy');
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await page.evaluate(() => { window.mapDelay = 20; window.ServiceMap.open('map-one'); });
    await expect(side(page)).toContainText('Not everything could be read');
    expect(await page.evaluate(() => window.mapRequests.length)).toBe(1);
    await expect(side(page)).toContainText('Containers changed while');
    await dialog(page).locator('[data-view="list"]').click();
    await expect(dialog(page).locator('.sm-list')).toContainText(name);
    expect(await page.evaluate(() => [window.pwned, document.querySelectorAll('.service-map-dialog img').length])).toEqual([undefined, 0]);

    await page.evaluate(() => { window.mapReply = {success: false, reason: 'busy'}; });
    // A failed reading leaves the last map, and says whose state it is.
    await dialog(page).locator('.sm-rescan').click();
    await expect(dialog(page).locator('.sm-stale')).toContainText('This server is being read right now');
    await expect(dialog(page).locator('.sm-stale')).toContainText('You see the state of');
    await expect(dialog(page).locator('.sm-list')).toContainText(name);
    await page.evaluate(() => { window.mapReply = {success: true, map: {nodes: [], routes: []}}; });
    await dialog(page).locator('.sm-stale').getByRole('button', {name: 'Try again'}).click();
    await expect(dialog(page).locator('.sm-stale')).toBeHidden();
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    expect(errors).toEqual([]);
});

test('the map keeps to the page on a phone and stays readable in every theme', async ({page}, testInfo) => {
    test.setTimeout(90_000);
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 390, height: 844});
    await openWorkspace(page, {success: true, map: docker});
    await page.locator('#compactSessionMenuBtn').click();
    await page.locator('#compactMapAction').click();
    await expect(dialog(page).locator('.sm-zones')).toBeVisible();
    const fits = () => dialog(page).evaluate(element => element.scrollWidth <= element.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth);
    expect(await fits()).toBe(true);
    await dialog(page).locator('[data-view="list"]').click();
    expect(await fits()).toBe(true);
    await dialog(page).locator('.sm-list button.sm-row', {hasText: 'nextcloud-db'}).click();
    await expect(side(page).locator('.sm-back')).toBeFocused();
    await expect(dialog(page).locator('.sm-main')).toBeHidden();
    expect(await fits()).toBe(true);
    await side(page).locator('.sm-back').click();
    await reviewScreenshot(page, {path: testInfo.outputPath('phone.png')});
    await show(page, 'zones');
    for (const width of [360, 820, 1100, 1700]) {
        await page.setViewportSize({width, height: 800});
        await expect.poll(() => dialog(page).locator('.sm-scroll').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
        expect(await fits()).toBe(true);
        await expect.poll(() => faults(page)).toEqual({covered: [], cut: []});
        // The way out stands beside the title, not in a line of its own.
        const [title, close] = await Promise.all(['#serviceMapTitle', '.sm-close'].map(name => dialog(page).locator(name).boundingBox()));
        expect(Math.abs(title.y + title.height / 2 - close.y - close.height / 2)).toBeLessThan(16);
    }
    // The other views need room and scroll in their own box; the page never does.
    await page.setViewportSize({width: 390, height: 844});
    for (const view of ['flow', 'rings']) {
        await show(page, view);
        expect(await fits()).toBe(true);
        expect((await faults(page)).covered).toEqual([]);
    }
    await page.setViewportSize({width: 1280, height: 800});
    await withoutTransitions(page);
    const weak = {};
    for (const [view, theme] of ['zones', 'flow', 'rings'].flatMap(name => THEMES.map(theme => [name, theme]))) {
        if (await dialog(page).locator(`[data-view="${view}"]`).getAttribute('aria-pressed') !== 'true') await show(page, view);
        await page.evaluate(name => { document.documentElement.dataset.theme = name; document.body.dataset.theme = name; }, theme);
        const contrast = await dialog(page).evaluate(element => {
            const context = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
            const known = new Map();
            const luminance = (...layers) => {
                const key = layers.join();
                if (known.has(key)) return known.get(key);
                context.clearRect(0, 0, 1, 1);
                for (const color of layers) { context.fillStyle = color; context.fillRect(0, 0, 1, 1); }
                const [r, g, b] = [...context.getImageData(0, 0, 1, 1).data].map(value => (value / 255 <= 0.04045 ? value / 255 / 12.92 : ((value / 255 + 0.055) / 1.055) ** 2.4));
                known.set(key, 0.2126 * r + 0.7152 * g + 0.0722 * b);
                return known.get(key);
            };
            const ratio = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
            const style = item => getComputedStyle(item);
            const ground = style(element).backgroundColor;
            // The film has a ground of its own; the brightest part behind the words counts.
            const film = style(element.querySelector('.sm-main')).backgroundColor;
            const cards = [...element.querySelectorAll('.sm-card')];
            const results = cards.flatMap(card => [...card.querySelectorAll('strong, small, em')].map(text => ratio(
                luminance(film, style(card).backgroundColor), luminance(style(text).color))));
            for (const text of element.querySelectorAll('.sm-column, .sm-zone > h3 > *, .sm-wall > span, .sm-legend, .sm-legend span')) results.push(ratio(luminance(film), luminance(style(text).color)));
            const panel = style(element.querySelector('.sm-side')).backgroundColor;
            for (const text of element.querySelectorAll('.sm-side :is(.sm-lead, .sm-hint, .sm-row strong, .sm-tag)')) results.push(ratio(luminance(ground, panel), luminance(style(text).color)));
            return Math.min(...results);
        });
        if (contrast < 4.5) weak[`${view} ${theme}`] = contrast;
    }
    expect(weak).toEqual({});
});

// 130 containers, half of them behind one web server.
function many() {
    const map = structuredClone(docker);
    const web = map.nodes.find(node => node.proxy).id;
    const id = index => `c:${String(index).padStart(12, 'f')}`;
    for (let index = 0; index < 120; index += 1) {
        map.nodes.push({id: id(index), kind: 'container', name: `service-number-${index}`, image: 'x', state: 'running', project: `p${index % 17}`});
        if (index < 50) map.routes.push({id: `m${index}`, proxy: web, domain: `host-${index}.lab.test`, path: '/', kind: 'forward', target: `http://x${index}:80`, to: id(index)});
        else if (index % 3 === 0) map.ports.push({port: 9000 + index, protocol: 'tcp', address: '0.0.0.0', scope: 'all', node: id(index)});
        if (index % 5 === 1) map.links.push({from: id(index - 1), to: id(index), kind: 'depends'});
    }
    return map;
}

test('names and places hold on narrow pages, with long names and in the list', async ({page}) => {
    const map = structuredClone(docker);
    map.nodes.find(item => item.name === 'jellyfin').name = 'x'.repeat(128);
    await login(page, 'e2e_admin', {workspace: false});
    await openWorkspace(page, {success: true, map});
    await page.evaluate(() => ServiceMap.open('map-one'));
    await ready(page);
    await show(page, 'zones');
    const tallest = await dialog(page).locator('.sm-tiles .sm-card').evaluateAll(cards => Math.max(...cards.map(card => card.offsetHeight)));
    expect(tallest, 'a long name does not blow up its row').toBeLessThan(170);
    for (const width of [1366, 1000]) {
        await page.setViewportSize({width, height: 760});
        await show(page, 'flow');
        const covered = await dialog(page).locator('.sm-stage').evaluate(stage => {
            const boxes = selector => [...stage.querySelectorAll(selector)].map(item => item.getBoundingClientRect());
            return boxes('.sm-column').filter(head => [...boxes('.sm-card'), ...boxes('.sm-column')].some(box => box.left !== head.left
                ? box.left < head.right && head.left < box.right && box.top < head.bottom && head.top < box.bottom : box.top > head.top && box.top < head.bottom)).length;
        });
        expect(covered, `column names at ${width}`).toBe(0);
        expect(await dialog(page).locator('.sm-scroll').evaluate(box => box.scrollWidth - box.clientWidth), `flow fits at ${width}`).toBeLessThanOrEqual(0);
    }
    await dialog(page).locator('[data-view="list"]').click();
    await page.setViewportSize({width: 800, height: 760});
    await expect.poll(() => dialog(page).locator('.sm-ports-film').evaluate(film => film.querySelector('.sm-stage').offsetWidth - film.clientWidth)).toBeLessThanOrEqual(0);
    await page.setViewportSize({width: 390, height: 844});
    await show(page, 'flow');
    expect(await dialog(page).locator('.sm-column').evaluateAll(heads => heads.filter(head => head.scrollWidth > head.clientWidth + 1).map(head => head.textContent)), 'column names on a phone').toEqual([]);
    await dialog(page).locator('[data-view="rings"]').click();
    await expect.poll(() => dialog(page).locator('.sm-scroll').evaluate(box => Math.abs(box.scrollLeft * 2 - (box.scrollWidth - box.clientWidth)))).toBeLessThan(4);
});

test('every view shows every block of any server, and the account decides which one opens', async ({page}) => {
    test.setTimeout(90_000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.goto('/settings#preferences');
    const select = page.locator('#settingsXrayView');
    await expect(select).toHaveValue('zones');
    await select.selectOption('rings');
    await expect(select).toHaveAttribute('data-saved', 'rings');
    await page.setViewportSize({width: 1500, height: 900});
    try {
        await openWorkspace(page, {success: true, map: docker});
        await page.evaluate(() => window.ServiceMap.open('map-one'));
        await expect(dialog(page).locator('.sm-rings')).toBeVisible();
        for (const name of ['docker-01', 'web-01', 'web-01-guest', 'edge-01', 'host-apache', 'host-caddy', 'many']) {
            const map = name === 'many' ? many() : require(`../js/fixtures/service-map/${name}.json`);
            await page.evaluate(reply => { window.mapReply = {success: true, map: reply}; }, map);
            await dialog(page).locator('.sm-rescan').click();
            await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
            const wanted = await page.evaluate(reply => {
                const model = window.ServiceMapModel.read(reply);
                return window.ServiceMapModel.blocks(model).map(block => block.ref).sort();
            }, map);
            for (const view of ['zones', 'flow', 'rings']) {
                await show(page, view);
                const shown = await dialog(page).locator('.sm-card').evaluateAll(cards => cards.map(card => card.dataset.ref));
                expect(wanted.filter(ref => !shown.includes(ref)), `${name} in ${view}`).toEqual([]);
                expect((await faults(page)).covered, `${name} in ${view}`).toEqual([]);
            }
        }
        await page.keyboard.press('Escape');
        // The view chosen last stays for this tab.
        await page.evaluate(() => window.ServiceMap.open('map-one'));
        await expect(dialog(page).locator('[data-view="rings"]')).toHaveAttribute('aria-pressed', 'true');
        const refused = await page.request.post('/api/account/preferences', {data: {xray_view: 'plates'}, headers: {'X-CSRFToken': await csrfToken(page)}});
        expect(refused.status()).toBe(400);
        expect(errors).toEqual([]);
    } finally {
        await page.request.post('/api/account/preferences', {data: {xray_view: 'zones'}, headers: {'X-CSRFToken': await csrfToken(page)}});
    }
});

test('the diagnostics show the open ports on request and lead into the map', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1500, height: 900});
    await openWorkspace(page, {success: true, map: docker});
    await page.locator('#contextDiagnosticsTab').click();
    const ports = page.locator('#sessionDiagnosticsPorts');
    await expect(ports).toContainText('Shows which program answers at each open port');
    expect(await page.evaluate(() => window.mapRequests.length), 'nothing is read unasked').toBe(0);
    await ports.getByRole('button', {name: 'Read open ports'}).click();
    const db = docker.nodes.find(node => node.name === 'nextcloud-db').id;
    const port = ports.locator(`.sm-card[data-ref="ports:${db}"]`);
    await expect(port).toHaveText('5432');
    await expect(port).toHaveAttribute('aria-label', /Ports of nextcloud-db: Port 5432/);
    await expect(port).toHaveClass(/is-critical/);
    await expect(ports.locator('.sm-card', {hasText: 'nextcloud-redis'})).toHaveCount(0);
    expect(await page.evaluate(() => { const box = document.querySelector('.session-diagnostics-content'); return box.scrollWidth - box.clientWidth; })).toBeLessThanOrEqual(1);
    await reviewScreenshot(page, {path: testInfo.outputPath('ports.png')});
    // What is offered for the map is offered here, and nothing else.
    const offered = change => page.evaluate(value => {
        const session = SessionManager.sessions['map-one'];
        session.guest = value;
        window.ServiceMapPorts.show('map-one');
        const shown = !document.getElementById('sessionDiagnosticsPorts').hidden;
        delete session.guest;
        window.ServiceMapPorts.show('map-one');
        return shown;
    }, change);
    expect([await offered({kind: 'lxc'}), await offered(undefined)]).toEqual([false, true]);
    await expect.poll(() => ports.locator('.sm-card strong').evaluateAll(names => names.filter(name => name.scrollWidth > name.clientWidth + 1).map(name => name.textContent))).toEqual([]);
    await port.click();
    await expect(dialog(page).locator(`.sm-flow .sm-card[data-ref="ports:${db}"]`)).toHaveAttribute('aria-pressed', 'true');
    await expect(side(page)).toContainText('5432/tcp');
    expect(await page.evaluate(() => window.mapRequests.length), 'the same reading is shown').toBe(1);
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    // A failed reading says why and leaves what was known.
    await page.evaluate(() => { window.mapReply = {success: false, reason: 'busy'}; });
    await ports.getByRole('button', {name: 'Scan again'}).click();
    await expect(ports).toContainText('This server is being read right now');
    await expect(port).toHaveCount(1);
});

test('the open ports keep their place, and the map its details, while the page moves on', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1500, height: 700});
    const map = structuredClone(docker);
    map.ports.push({protocol: 'udp', address: '0.0.0.0', port: 51820, scope: 'all'});
    await openWorkspace(page, {success: true, map});
    await page.locator('#contextDiagnosticsTab').click();
    const ports = page.locator('#sessionDiagnosticsPorts');
    await ports.getByRole('button', {name: 'Read open ports'}).click();
    await expect(ports).toContainText('Further open ports: 51820/udp');
    const film = ports.locator('.sm-ports-film');
    const card = film.locator('button[data-ref^="ports:"]').last();
    const ref = await card.getAttribute('data-ref');
    await card.focus();
    const top = await film.evaluate(box => box.scrollTop);
    // Two minutes later the diagnostics are drawn again.
    await page.evaluate(() => { const now = Date.now; Date.now = () => now() + 2 * 60_000; ServiceMapPorts.show('map-one'); });
    await expect(ports).toContainText('minutes ago');
    await expect(card).toBeFocused();
    expect(await film.evaluate(box => box.scrollTop)).toBe(top);
    // The map reads again; the way back still leads to the pressed port.
    await page.keyboard.press('Enter');
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect.poll(() => page.evaluate(() => window.mapRequests.length)).toBe(2);
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
    await expect(dialog(page).locator(`.sm-card[data-ref="${ref}"]`)).toHaveAttribute('aria-pressed', 'true');
    const last = side(page).locator('button').last();
    await last.focus();
    const depth = await side(page).evaluate(box => { box.scrollTop = 40; return box.scrollTop; });
    const before = await dialog(page).locator('.sm-stage').evaluate(stage => stage.offsetWidth);
    await page.setViewportSize({width: 1300, height: 700});
    await expect.poll(() => dialog(page).locator('.sm-stage').evaluate(stage => stage.offsetWidth)).not.toBe(before);
    await expect(last).toBeFocused();
    expect(await side(page).evaluate(box => box.scrollTop)).toBe(depth);
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await expect(ports.locator(`[data-ref="${ref}"]`)).toBeFocused();
    // On a phone the drawing waits behind the details, where it was.
    await page.setViewportSize({width: 390, height: 700});
    await page.evaluate(() => ServiceMap.open('map-one'));
    await ready(page);
    await show(page, 'flow');
    const scroll = dialog(page).locator('.sm-scroll');
    const block = dialog(page).locator('.sm-flow .sm-card[data-ref^="node:"]').last();
    await block.scrollIntoViewIfNeeded();
    const place = await scroll.evaluate(box => box.scrollTop);
    expect(place).toBeGreaterThan(0);
    await block.click();
    await page.evaluate(() => new Promise(done => { requestAnimationFrame(() => requestAnimationFrame(done)); }));
    await expect(dialog(page).locator('.sm-back')).toBeFocused();
    await dialog(page).locator('.sm-back').click();
    await expect.poll(() => scroll.evaluate(box => box.scrollTop)).toBe(place);
});

test('on a phone the tabs of the session tools keep their room', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 390, height: 844});
    await openWorkspace(page, {success: true, map: docker});
    await expect(page.locator('html')).toHaveAttribute('data-form', 'phone');
    await page.locator('#contextDiagnosticsTab').evaluate(tab => tab.click());
    await expect(page.locator('#sessionDiagnosticsMapCard')).toBeVisible();
    await expect(page.locator('#contextMapBtn')).toBeHidden();
    const widths = await page.locator('#contextWorkspaceTabs > button').evaluateAll(tabs => tabs.map(tab => tab.offsetWidth));
    expect(Math.min(...widths)).toBeGreaterThan(50);
});

test('only UDP ports are no reason to say that nothing is open', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: {...docker, routes: [], findings: [], ports: [{protocol: 'udp', address: '0.0.0.0', port: 51820, scope: 'all', program: 'wg'}]}});
    await page.locator('#contextDiagnosticsTab').click();
    const ports = page.locator('#sessionDiagnosticsPorts');
    await ports.getByRole('button', {name: 'Read open ports'}).click();
    await expect(ports).toContainText('Further open ports: 51820/udp (wg)');
    await expect(ports).not.toContainText('No port was found');
});

test('stopping a container names what is known to depend on it', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: docker});
    const id = name => docker.nodes.find(node => node.name === name).id.slice(2);
    const impact = container => page.evaluate(value => window.ServiceMap.impact('map-one', value), container);
    expect(await impact(id('nextcloud-db')), 'nothing is claimed without a reading').toBeNull();
    await page.evaluate(() => window.ServiceMap.read('map-one'));
    const db = await impact(`${id('nextcloud-db')}${'0'.repeat(52)}`);
    expect([db.sure, db.maybe, db.unresolved]).toEqual([[], ['cloud.lab.test', 'nextcloud'], 0]);
    expect((await impact(id('jellyfin'))).sure.sort()).toEqual(['media.lab.test', 'photos.lab.test']);
    expect(await impact('')).toBeNull();
    expect(await impact('ffffffffffff')).toBeNull();
    // An old reading says nothing about now.
    await page.evaluate(() => { const now = Date.now; Date.now = () => now() + 10 * 60_000; });
    expect(await impact(id('jellyfin'))).toBeNull();
});

const ready = page => expect(dialog(page)).toHaveAttribute('data-state', 'ready');
async function closeMap(page) {
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
}

test('the map is in reach beside the terminal, in the search and on every host', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1500, height: 900});
    await openWorkspace(page, {success: true, map: docker});
    const beside = page.locator('#contextMapBtn');
    for (const width of [1500, 1200]) {
        await page.setViewportSize({width, height: 900});
        await expect(beside).toBeVisible();
        // No tool lies over another, and the button is as easy to hit as its neighbours.
        const boxes = await page.locator('.context-workspace-tab:visible').evaluateAll(items => items.map(item => item.getBoundingClientRect().toJSON()));
        expect(boxes).toHaveLength(5);
        for (const [index, box] of boxes.entries()) {
            expect(box.right).toBeLessThanOrEqual(width + 1);
            expect(Math.min(box.width, box.height)).toBeGreaterThanOrEqual(40);
            for (const other of boxes.slice(index + 1)) expect(box.right <= other.left + 1 || box.bottom <= other.top + 1).toBe(true);
        }
        await beside.click();
        await ready(page);
        await closeMap(page);
        await expect(beside).toBeFocused();
    }
    await page.setViewportSize({width: 1500, height: 900});

    await page.evaluate(() => window.openCommandPalette());
    await page.locator('#commandPaletteInput').fill('x-ray');
    await page.locator('.palette-item').first().click();
    await ready(page);
    await closeMap(page);

    const id = await page.evaluate(() => window.ProfileManager.profiles[0].id);
    await openView(page, 'overview');
    const onCard = page.locator(`[data-key="map-card:${id}"]`);
    await expect(onCard).toHaveText(/X-ray view/);
    await onCard.click();
    await ready(page);
    await closeMap(page);
    await expect(onCard).toBeFocused();
    // The list is rebuilt while the map is open: the way back leads to the same card.
    await onCard.click();
    await ready(page);
    await page.evaluate(key => { const old = document.querySelector(`[data-key="${key}"]`); old.replaceWith(old.cloneNode(true)); }, `map-card:${id}`);
    await closeMap(page);
    await expect(onCard).toBeFocused();
    await page.evaluate(() => window.dispatchEvent(new CustomEvent('languageChanged')));
    await page.locator(`[data-key="head:${id}"]`).click();
    await page.locator('.od-host-map').click();
    await ready(page);
    await closeMap(page);
    const name = await page.evaluate(() => window.ProfileManager.profiles[0].name);
    await page.locator('.od-city-house').filter({has: page.locator('title', {hasText: name})}).first().click();
    await page.locator('#odCityInfo .od-city-map').click();
    await ready(page);
    await closeMap(page);

    await openView(page, 'hosts');
    await page.locator(`.profile-inspect-button[data-profile-id="${id}"]`).click();
    await page.locator('#profileDetailView [data-profile-action="service-map"]').click();
    await ready(page);
    await closeMap(page);
    const card = page.locator(`[data-profile-card-id="${id}"]`);
    await card.locator('summary').first().click();
    await card.locator('[data-profile-action="service-map"]').click();
    await ready(page);
    await closeMap(page);
    await expect(card.locator('summary').first()).toBeFocused();
    // However long the way was: a reading serves for a minute and no longer.
    expect(await page.evaluate(() => window.mapRequests.length)).toBeGreaterThanOrEqual(1);

    await openView(page, 'workspaces');
    // Windows has nothing to read, and without WebSSH there is no way to the server.
    await page.evaluate(() => { SessionManager.sessions['map-one'].detectedPlatform = 'windows'; window.dispatchEvent(new CustomEvent('session-workspace-change')); });
    await expect(beside).toBeDisabled();
    await expect(beside).toHaveAttribute('title', 'The map needs a Linux server.');
    await page.evaluate(() => { SessionManager.sessions['map-one'].detectedPlatform = 'debian'; window.dispatchEvent(new CustomEvent('session-workspace-change')); });
    await expect(beside).toBeEnabled();
    await page.evaluate(() => window.socket.disconnect());
    await expect(beside).toBeDisabled();
    await page.evaluate(() => window.socket.connect());
    await expect(beside).toBeEnabled();
    await page.evaluate(() => SessionManager.closeSession('map-one'));
    await expect(beside).toBeDisabled();
    await expect(beside).toHaveAttribute('title', /needs an open SSH session/);
    // It says what is missing instead of doing nothing.
    await beside.dispatchEvent('click');
    await expect(page.locator('.notification', {hasText: 'needs an open SSH session'}).last()).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
});

test('a host without a session is connected first, and only a finished attempt opens the map', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: docker});
    const id = await page.evaluate(async () => {
        const [profile] = window.ProfileManager.profiles;
        SessionManager.closeSession('map-one');
        window.launches = [];
        window.launchProfileForPane = profileId => {
            window.launches.push(profileId);
            SessionManager.createPendingConnection('req-map', 'lab.invalid', 'ops', 22);
            return 'connect';
        };
        window.arrive = () => {
            SessionManager.clearPendingConnection('req-map');
            SessionManager.createSession({session_id: `map-${window.launches.length}`, profile_id: profile.id, host: 'lab.invalid', port: 22, username: 'ops'});
            SessionManager.assignSessionToPane(`map-${window.launches.length}`, 0);
        };
        return profile.id;
    });
    // Ended without a session: a later one of the same host opens no map.
    await openView(page, 'overview');
    await page.locator(`[data-key="map-card:${id}"]`).click();
    expect(await page.evaluate(() => window.launches)).toEqual([id]);
    await expect(page.locator('.notification', {hasText: 'The X-ray view reads live. WebSSH connects to'})).toBeVisible();
    await page.evaluate(() => SessionManager.clearPendingConnection('req-map'));
    await page.waitForTimeout(1500);
    await page.evaluate(() => window.arrive());
    await page.waitForTimeout(300);
    await expect(dialog(page)).toHaveCount(0);
    await page.evaluate(() => SessionManager.closeSession('map-1'));

    await openView(page, 'overview');
    await page.locator(`[data-key="map-card:${id}"]`).click();
    await page.waitForTimeout(1500);
    await expect(dialog(page)).toHaveCount(0);
    await page.evaluate(() => window.arrive());
    await ready(page);
    expect(await page.evaluate(() => window.mapRequests)).toEqual([{session_id: 'map-2'}]);
    await closeMap(page);
    await expect(page.locator('#terminalGrid')).toBeVisible();

    // The map of another session is open when the connection arrives: this one follows it.
    await page.evaluate(() => {
        SessionManager.closeSession('map-2');
        SessionManager.createSession({session_id: 'map-loose', host: 'loose.invalid', port: 22, username: 'ops'});
    });
    await page.evaluate(profileId => { window.ServiceMap.openHost(profileId); window.ServiceMap.open('map-loose'); }, id);
    await ready(page);
    await page.evaluate(() => window.arrive());
    await page.waitForTimeout(300);
    await expect(dialog(page).locator('.sm-host')).toHaveText(/loose/);
    await page.keyboard.press('Escape');
    await expect(dialog(page).locator('.sm-host')).not.toHaveText(/loose/);
    await ready(page);
    expect(await page.evaluate(() => window.mapRequests.at(-1))).toEqual({session_id: 'map-3'});
});

test('the map never passes an old reading off as the present', async ({page}) => {
    await page.clock.install({time: new Date('2026-12-29T23:55:00')});
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: docker});
    const requests = () => page.evaluate(() => window.mapRequests.length);
    const open = () => page.evaluate(() => window.ServiceMap.open('map-one'));
    const note = dialog(page).locator('.sm-stale');
    await open();
    await ready(page);
    await expect(note).toBeHidden();
    await closeMap(page);
    await page.clock.fastForward(30_000);
    await open();
    await ready(page);
    expect(await requests()).toBe(1);
    await closeMap(page);
    // Opened later it reads anew.
    await page.clock.fastForward(60_000);
    await open();
    await ready(page);
    expect(await requests()).toBe(2);
    // Left open it grows old, says so and reads nothing by itself.
    await page.clock.fastForward(3 * 60_000);
    await expect(dialog(page).locator('.sm-read')).toHaveText(/3 minutes ago/);
    await expect(note).toBeHidden();
    await page.clock.fastForward(3 * 60_000);
    await expect(note).toContainText('may have changed since this reading');
    // Past midnight the time alone would mislead.
    await expect(dialog(page).locator('.sm-read')).toHaveText(/Dec 29, 2026.*6 minutes ago/);
    expect(await requests()).toBe(2);
    await note.getByRole('button', {name: 'Scan again'}).click();
    await expect(note).toBeHidden();
    await ready(page);
    expect(await requests()).toBe(3);

    // A clock set back makes no reading young again.
    await closeMap(page);
    await page.evaluate(() => { const now = Date.now; Date.now = () => now() - 3_600_000; });
    await open();
    await ready(page);
    expect(await requests()).toBe(4);
    await page.evaluate(() => { const now = Date.now; Date.now = () => now() - 3_600_000; });
    await page.clock.fastForward(16_000);
    await expect(note).toContainText('may have changed since this reading');
    await note.getByRole('button', {name: 'Scan again'}).click();
    await ready(page);
    expect(await requests()).toBe(5);

    // Without WebSSH and without the session the map stays, marked as past.
    await page.evaluate(() => window.socket.disconnect());
    await expect(note).toContainText('No connection to the server. You see the state of');
    await expect(note.getByRole('button')).toHaveCount(0);
    await expect(dialog(page).locator('.sm-rescan')).toBeDisabled();
    await page.evaluate(() => window.socket.connect());
    await expect(note).toBeHidden();
    await expect(dialog(page).locator('.sm-rescan')).toBeEnabled();
    expect(await requests()).toBe(5);
    await page.evaluate(() => SessionManager.updateSessionStatus('map-one', 'disconnected', ''));
    await expect(note).toContainText('No connection to the server');
    await expect(tile(page, 'cloud')).toBeVisible();
    await page.evaluate(() => SessionManager.removeSessionUI('map-one'));
    await expect(tile(page, 'cloud')).toBeVisible();
    await page.evaluate(() => { window.launches = []; window.launchProfileForPane = id => { window.launches.push(id); return 'connect'; }; });
    await note.getByRole('button', {name: 'Connect again'}).click();
    await expect(dialog(page)).toHaveCount(0);
    expect(await page.evaluate(() => [window.launches, window.ProfileManager.profiles[0].id])).toEqual([[expect.any(String)], expect.any(String)]);
});

test('keys stay in the map while the server is read', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: docker});
    const within = () => page.evaluate(() => { const box = document.querySelector('.service-map-dialog'); return box !== document.activeElement && box.contains(document.activeElement); });
    await page.evaluate(() => { window.mapDelay = 1200; });
    await page.locator('#contextMapBtn').click();
    await expect(dialog(page)).toHaveAttribute('data-state', 'busy');
    await expect(dialog(page).locator('[role="status"]')).toHaveText('Reading the server…');
    expect(await within()).toBe(true);
    await page.keyboard.press('Control+k');
    await ready(page);
    expect(await within()).toBe(true);
    await expect(page.locator('#commandPaletteInput')).toBeHidden();
    const rescan = dialog(page).locator('.sm-rescan');
    await rescan.focus();
    await page.keyboard.press('Enter');
    await expect(dialog(page)).toHaveAttribute('data-state', 'busy');
    expect(await within()).toBe(true);
    await ready(page);
    await expect(rescan).toBeFocused();
});

test('findings that read alike and a changed address are told apart', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    const map = structuredClone(docker);
    const [route] = map.routes.filter(item => item.domain === 'docs.lab.test');
    const other = map.nodes.find(item => item.name === 'jellyfin');
    Object.assign(other, {state: 'exited'});
    map.routes.push({...route, id: 'd90', path: '/api', to: other.id});
    map.findings.push({code: 'target_stopped', severity: 'critical', node: other.id, route: 'd90'});
    await openWorkspace(page, {success: true, map});
    await page.evaluate(() => window.ServiceMap.open('map-one'));
    await ready(page);
    await expect(side(page)).toContainText('docs.lab.test is not running (paperless)');
    await expect(side(page)).toContainText('docs.lab.test is not running (jellyfin)');
    await expect(side(page)).toContainText('Findings: 4');
    await closeMap(page);
    // The session still runs on the old address: the saved host needs another.
    const found = await page.evaluate(() => {
        const [host] = window.ProfileManager.profiles;
        const session = SessionManager.sessions['map-one'];
        Object.assign(session, {host: host.host, port: host.port, username: host.username, jumpHostId: host.jump_host_id || null, socksProxyId: host.socks_proxy_id || null});
        const before = window.ServiceMap.sessionFor(host.id);
        const address = host.host;
        host.host = '192.0.2.77';
        const after = window.ServiceMap.sessionFor(host.id);
        host.host = address;
        return [before, after];
    });
    expect(found).toEqual(['map-one', null]);
});

test('an ended session leads back to the map, and a lost first reading says why', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: false, reason: 'unavailable'});
    await page.evaluate(() => { window.mapDelay = 600; window.ServiceMap.open('map-one'); });
    await expect(dialog(page)).toHaveAttribute('data-state', 'busy');
    await page.evaluate(() => SessionManager.updateSessionStatus('map-one', 'disconnected', ''));
    await expect(side(page)).toContainText('needs an open SSH session');
    await expect(side(page).getByRole('button', {name: 'Connect again'})).toBeVisible();
    await closeMap(page);
    const beside = page.locator('#contextMapBtn');
    await expect(beside).toBeEnabled();
    await expect(beside).toHaveAttribute('title', /without one it connects first/);
    await page.evaluate(() => { window.launches = []; window.launchProfileForPane = id => { window.launches.push(id); return 'rejected'; }; });
    await beside.click();
    expect(await page.evaluate(() => window.launches.length)).toBe(1);
    // A session nobody saved has only its own tab to go back to.
    await page.evaluate(() => {
        SessionManager.createSession({session_id: 'map-loose', host: 'loose.invalid', port: 22, username: 'ops'});
        SessionManager.assignSessionToPane('map-loose', 0);
        window.mapReply = {success: false, reason: 'timeout'};
        window.ServiceMap.open('map-loose');
    });
    await expect(side(page).getByRole('button', {name: 'Try again'})).toBeVisible();
    await page.evaluate(() => SessionManager.updateSessionStatus('map-loose', 'disconnected', ''));
    await side(page).getByRole('button', {name: 'Go to the session'}).click();
    await expect(dialog(page)).toHaveCount(0);
    await expect(page.locator('#terminalGrid')).toBeVisible();
});

test('a session from the connection form counts as the session of its saved host', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: docker});
    const id = await page.evaluate(() => {
        SessionManager.closeSession('map-one');
        const host = window.ProfileManager.profiles.find(item => !item.jump_host_id && !item.socks_proxy_id);
        window.launches = [];
        window.launchProfileForPane = profileId => { window.launches.push(profileId); return 'rejected'; };
        for (const name of ['map-form', 'map-later']) SessionManager.createSession({session_id: name, host: host.host, port: host.port, username: host.username});
        SessionManager.assignSessionToPane('map-form', 0);
        window.ServiceMap.openHost(host.id);
        return host.id;
    });
    await ready(page);
    expect(id).toBeTruthy();
    expect(await page.evaluate(() => [window.launches, window.mapRequests])).toEqual([[], [{session_id: 'map-form'}]]);
});

test('the real connection form keeps, repeats and drops the wish for the map', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await openWorkspace(page, {success: true, map: docker});
    const id = await page.evaluate(() => {
        SessionManager.closeSession('map-one');
        window.arrive = name => {
            const [host] = window.ProfileManager.profiles;
            SessionManager.createSession({session_id: name, profile_id: host.id, host: host.host, port: host.port, username: host.username});
            SessionManager.assignSessionToPane(name, 0);
        };
        return window.ProfileManager.profiles[0].id;
    });
    const form = page.locator('#connectionModal');
    const press = async () => {
        await openView(page, 'overview');
        await page.locator(`[data-key="map-card:${id}"]`).click();
        await expect(form).toBeVisible();
    };
    // Closed without connecting: a session that comes right after opens no map.
    await press();
    await page.keyboard.press('Escape');
    await expect(form).toBeHidden();
    await page.evaluate(() => window.arrive('map-plain'));
    await page.waitForTimeout(300);
    await expect(dialog(page)).toHaveCount(0);
    await page.evaluate(() => SessionManager.closeSession('map-plain'));
    // Pressed again while the attempt runs: one attempt, and its session still opens the map.
    await press();
    await page.evaluate(profileId => {
        window.launches = 0;
        const launch = window.launchProfileForPane;
        window.launchProfileForPane = (...values) => { window.launches += 1; return launch(...values); };
        window.ServiceMap.openHost(profileId);
    }, id);
    expect(await page.evaluate(() => window.launches)).toBe(0);
    await page.evaluate(() => { window.arrive('map-wanted'); });
    await ready(page);
    expect(await page.evaluate(() => window.mapRequests)).toEqual([{session_id: 'map-wanted'}]);
});

test('the classic overview leads to the map', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await overviewLayout(page, 'classic');
    await openWorkspace(page, {success: true, map: docker});
    const id = await page.evaluate(() => window.ProfileManager.profiles[0].id);
    await openView(page, 'overview');
    const link = page.locator(`[data-overview-key="map:${id}"]`).first();
    await link.click();
    await ready(page);
    await closeMap(page);
    await expect(link).toBeFocused();
    // Neither of the two buttons on a row covers the other.
    const boxes = await page.locator('.overview-host-entry').first().locator('.overview-host-map, summary').evaluateAll(items => items.map(item => item.getBoundingClientRect().toJSON()));
    expect(Math.min(...boxes.map(box => box.bottom))).toBeLessThanOrEqual(Math.max(...boxes.map(box => box.top)));
    await overviewLayout(page, 'dashboard');
});

test('the page of a host on a phone leads to the map', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 360, height: 740});
    await openWorkspace(page, {success: true, map: docker});
    const id = await page.evaluate(() => window.ProfileManager.profiles[0].id);
    await page.locator('#compactBack').click();
    await page.locator('.mobile-dock-item, [data-compact-page]').filter({hasText: 'Hosts'}).first().click();
    await page.locator(`[data-compact-key="details:${id}"]`).click();
    const link = page.locator('.compact-map-link');
    await expect(link).toContainText('X-ray view');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await link.click();
    await ready(page);
});

test('hosts appear when a file of the map does not load', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    const failures = [];
    page.on('pageerror', error => failures.push(error.message));
    await page.route(/service-map-entry[^/]*\.js/, route => route.abort());
    for (const layout of ['dashboard', 'classic']) {
        await overviewLayout(page, layout);
        await page.goto('/');
        await expect.poll(() => page.evaluate(() => Boolean(window.ProfileManager?.profilesLoaded))).toBe(true);
        expect(await page.evaluate(() => [Boolean(window.ServiceMap), Boolean(window.ServiceMap?.openHost)])).toEqual([true, false]);
        await openView(page, 'overview');
        const name = await page.evaluate(() => window.ProfileManager.profiles[0].name);
        await expect(page.getByText(name, {exact: true}).filter({visible: true}).first()).toBeVisible();
    }
    await overviewLayout(page, 'dashboard');
    expect(failures).toEqual([]);
});
