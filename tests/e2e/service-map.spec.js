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
    await expect(dialog(page).locator('.sm-stage')).not.toHaveClass(/is-closed/);
    await reviewScreenshot(page, {path: testInfo.outputPath('map.png')});
    // Every entry of one web server stands in one block, and each name can be read.
    await expect(dialog(page).locator('.sm-server')).toHaveCount(1);
    await expect(tile(page, 'docs.lab.test')).toContainText('Target not running');
    await expect(tile(page, 'nextcloud-db')).toContainText('Port 5432 open');
    expect(await dialog(page).locator('.sm-card strong').evaluateAll(items => items.filter(item => item.scrollWidth > item.clientWidth + 1
        || item.scrollHeight > item.clientHeight + 2).map(item => item.textContent))).toEqual([]);
    const legend = dialog(page).locator('.sm-legend');
    for (const words of ['Target found', 'Target is not running', 'Past the web server', 'Configured start dependency']) await expect(legend).toContainText(words);
    await expect(legend).not.toContainText('Target not assigned');

    // The web server is a container itself; its ports lead to it on the next page.
    const web = docker.nodes.find(node => node.proxy).id;
    await dialog(page).locator('[data-go="next"]').click();
    await expect(dialog(page).locator(`.sm-card[data-ref="ports:${web}"]`)).toContainText('Port 80');
    await reviewScreenshot(page, {path: testInfo.outputPath('map-next.png')});
    await dialog(page).locator('[data-go="previous"]').click();

    await side(page).locator('.sm-row', {hasText: 'nextcloud-db'}).click();
    await expect(side(page).locator('.sm-finding')).toContainText('5432');
    await expect(tile(page, 'nextcloud-db')).toHaveAttribute('aria-pressed', 'true');
    await side(page).locator('.sm-what-if').click();
    await expect(side(page).locator('.sm-affected')).toHaveText('cloud.lab.test');
    await expect(side(page)).toContainText('Probably affected');
    await expect(side(page)).not.toContainText('At least affected');
    await expect(tile(page, 'nextcloud-db')).toHaveClass(/is-failed/);
    await expect(tile(page, 'cloud')).toHaveClass(/is-likely/);
    await expect(tile(page, 'media')).toHaveClass(/is-dim/);
    await expect(legend).toHaveText(/At least affected\s*Probably affected/);
    await side(page).locator('.sm-what-if').click();
    await side(page).locator('.sm-back').click();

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

test('a server without a web server shows its open ports instead of empty levels', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1600, height: 900});
    const map = withoutWeb();
    const id = name => map.nodes.find(node => node.name === name).id;
    map.ports.push({protocol: 'tcp', address: '127.0.0.1', port: 9090, scope: 'local', node: id('jellyfin')});
    await openWorkspace(page, {success: true, map});
    await page.evaluate(() => window.ServiceMap.open('map-one'));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(dialog(page).locator('.sm-stage')).not.toHaveClass(/is-closed/);
    await expect(dialog(page).locator('.sm-sign')).toHaveText([/Open ports/, /Containers and programs/, /Data/]);
    await expect(side(page)).toContainText('No web server the map knows was found on this server');
    await reviewScreenshot(page, {path: testInfo.outputPath('ports.png')});
    const port = name => dialog(page).locator(`.sm-card[data-ref="ports:${id(name)}"]`);
    const container = name => dialog(page).locator(`.sm-card[data-ref="node:${id(name)}"]`);
    await expect(port('grafana')).toHaveText('Port 3000');
    await expect(port('nextcloud-db')).toHaveClass(/is-critical/);
    await expect(port('jellyfin')).toContainText('This server only');
    // Port and container stand above each other.
    const [above, below] = [await port('grafana').boundingBox(), await container('grafana').boundingBox()];
    expect(Math.abs(above.x - below.x)).toBeLessThan(1);
    expect(below.y).toBeGreaterThan(above.y + above.height);
    await port('grafana').click();
    await expect(container('grafana')).toHaveClass(/is-trail/);
    await expect(side(page).locator('.sm-row')).toHaveText([/3000\/tcp.*All addresses/]);
    await side(page).locator('.sm-chip', {hasText: 'grafana'}).click();
    await expect(container('grafana')).toHaveAttribute('aria-pressed', 'true');
    await expect(port('grafana')).toHaveClass(/is-trail/);

    // Nothing open: the level says so.
    await page.evaluate(() => { window.mapReply = {success: true, map: {...window.mapReply.map, ports: [], findings: []}}; });
    await dialog(page).locator('.sm-rescan').click();
    await expect(dialog(page).locator('.sm-blank')).toHaveText('No open port was assigned to these containers.');
});

test('programs of the server stand on the map with their ports', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 1600, height: 900});
    await openWorkspace(page, {success: true, map: apache});
    await page.evaluate(() => window.ServiceMap.open('map-one'));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(dialog(page).locator('.sm-stage')).not.toHaveClass(/is-closed/);
    // No data was read, so there is no empty level for it.
    await expect(dialog(page).locator('.sm-sign')).toHaveText([/Domains and ports/, /Web server/, /Containers and programs/]);
    const card = ref => dialog(page).locator(`.sm-card[data-ref="${ref}"]`);
    await expect(card('node:w:apache2')).toHaveCount(1);
    await expect(card('node:w:apache2')).toContainText('Entries not read');
    await expect(card('ports:w:apache2')).toHaveText('Port 80, 443');
    await expect(card('node:u:mariadb')).toContainText('Program');
    await expect(card('ports:u:mariadb')).toContainText('This server only');
    const [port, web, program] = [await card('ports:w:apache2').boundingBox(), await card('node:w:apache2').boundingBox(), await card('node:u:mariadb').boundingBox()];
    expect(port.y + port.height).toBeLessThan(web.y);
    expect(web.y + web.height).toBeLessThan(program.y);
    await expect(dialog(page).locator('.sm-legend')).toContainText('Belongs together');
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
    await dialog(page).locator('[data-view="map"]').click();
    await dialog(page).locator('.sm-rescan').click();
    await expect(card('route:d0')).toHaveText('→ web.sock');
    await expect(side(page).locator('.sm-source', {hasText: 'Caddy'}).locator('strong')).toHaveText('Caddy');
    await expect(card('node:u:board')).toHaveCount(1);
    await expect(card('route:d1').first()).toHaveText('→ old.sock');
    await expect(dialog(page).locator('.sm-card.is-open', {hasText: 'old.sock'})).toHaveAttribute('title', '/run/old/old.sock');
    await expect(dialog(page).locator('.sm-legend')).toContainText('Configured');
    await expect(dialog(page).locator('.sm-stage')).not.toHaveClass(/is-closed/);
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
    const card = ref => dialog(page).locator(`.sm-card[data-ref="${ref}"]`);
    await expect(card('ports:u:strange')).toHaveText('cloud.example.test +2Port 443');
    await expect(card('node:u:strange')).toContainText('Entries not read');
    await expect(card('ports:unknown')).toContainText('Port 22');
    await expect(card('ports:u:dns')).toHaveText('Port 53');
    await expect(card('ports:u:dns')).toHaveAttribute('aria-label', /Ports of dns: Port 53/);
    await expect(card('ports:u:inner')).toHaveText('inner.example.testPort 443 · This server only');
    await expect(card('node:a:mysql')).toContainText('Account');
    await expect(dialog(page).locator('.sm-legend')).toContainText('Assumed');
    await expect(dialog(page).locator('.sm-stage')).not.toHaveClass(/is-closed/);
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
    await login(page, 'e2e_admin', {workspace: false});
    await setServiceMap(page, true);
    await page.setViewportSize({width: 390, height: 844});
    await openWorkspace(page, {success: true, map: docker});
    await page.locator('#compactSessionMenuBtn').click();
    await page.locator('#compactMapAction').click();
    await expect(dialog(page).locator('.sm-list')).toBeVisible();
    const fits = () => dialog(page).evaluate(element => element.scrollWidth <= element.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth);
    expect(await fits()).toBe(true);
    await dialog(page).locator('.sm-list button.sm-row', {hasText: 'nextcloud-db'}).click();
    await expect(side(page).locator('.sm-back')).toBeFocused();
    await expect(dialog(page).locator('.sm-main')).toBeHidden();
    expect(await fits()).toBe(true);
    await side(page).locator('.sm-back').click();
    await reviewScreenshot(page, {path: testInfo.outputPath('phone.png')});
    await dialog(page).locator('[data-view="map"]').click();
    // The map divides its columns by the width instead of running out of the page.
    const total = {};
    for (const width of [360, 820, 1100, 1700]) {
        // No line crosses the name of a web server.
        const crossed = () => dialog(page).locator('.sm-stage').evaluate(stage => {
            const names = [...stage.querySelectorAll('.is-sign')].flatMap(sign => [...sign.children]).map(item => item.getBoundingClientRect());
            return [...stage.querySelectorAll('.sm-line .sm-way')].filter(way => names.some(name => {
                const matrix = way.getScreenCTM();
                for (let at = 0; at <= way.getTotalLength(); at += 3) {
                    const point = way.getPointAtLength(at).matrixTransform(matrix);
                    if (point.x > name.left && point.x < name.right && point.y > name.top && point.y < name.bottom) return true;
                }
                return false;
            })).length;
        });
        await page.setViewportSize({width, height: 800});
        await expect.poll(() => dialog(page).locator('.sm-scroll').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
        await expect.poll(crossed).toBe(0);
        // The way out stands beside the title, not in a line of its own.
        const [title, close] = await Promise.all(['#serviceMapTitle', '.sm-close'].map(name => dialog(page).locator(name).boundingBox()));
        expect(Math.abs(title.y + title.height / 2 - close.y - close.height / 2)).toBeLessThan(16);
        expect(await dialog(page).locator('.is-sign strong').evaluateAll(names => names.filter(name => name.scrollWidth > name.clientWidth + 1).map(name => name.textContent))).toEqual([]);
        total[width] = await dialog(page).locator('.sm-pager > span').textContent();
    }
    await page.setViewportSize({width: 1100, height: 720});
    await expect.poll(() => dialog(page).locator('.sm-scroll').evaluate(element => element.scrollHeight - element.clientHeight)).toBeLessThanOrEqual(1);
    expect(new Set(Object.values(total)).size).toBeGreaterThan(2);
    await page.setViewportSize({width: 1280, height: 800});
    await withoutTransitions(page);
    const weak = {};
    for (const theme of THEMES) {
        await page.evaluate(name => { document.documentElement.dataset.theme = name; document.body.dataset.theme = name; }, theme);
        const contrast = await dialog(page).evaluate(element => {
            const context = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
            const luminance = (...layers) => {
                context.clearRect(0, 0, 1, 1);
                for (const color of layers) { context.fillStyle = color; context.fillRect(0, 0, 1, 1); }
                const [r, g, b] = [...context.getImageData(0, 0, 1, 1).data].map(value => (value / 255 <= 0.04045 ? value / 255 / 12.92 : ((value / 255 + 0.055) / 1.055) ** 2.4));
                return 0.2126 * r + 0.7152 * g + 0.0722 * b;
            };
            const ratio = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
            const style = item => getComputedStyle(item);
            const ground = style(element).backgroundColor;
            const cards = [...element.querySelectorAll('.sm-card:not(.is-sign)')];
            const results = cards.flatMap(card => [...card.querySelectorAll('strong, small, em')].map(text => ratio(
                luminance(ground, style(card).backgroundColor), luminance(style(text).color))));
            for (const text of element.querySelectorAll('.sm-sign, .sm-network, .sm-legend')) results.push(ratio(luminance(ground), luminance(style(text).color)));
            const server = element.querySelector('.sm-server');
            results.push(ratio(luminance(ground, style(server).backgroundColor), luminance(style(element.querySelector('.is-sign strong')).color)));
            const panel = style(element.querySelector('.sm-side')).backgroundColor;
            for (const text of element.querySelectorAll('.sm-side :is(.sm-lead, .sm-hint, .sm-row strong, .sm-tag)')) results.push(ratio(luminance(ground, panel), luminance(style(text).color)));
            return Math.min(...results);
        });
        if (contrast < 4.5) weak[theme] = contrast;
    }
    expect(weak).toEqual({});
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
