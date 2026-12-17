const {test, expect} = require('playwright/test');
const {login, installSshConnectTrap, sshAttempts, assertNoExternalRequests, THEMES, csrfToken, waitForInventory} = require('./helpers');

// The city map is the default view of the infrastructure panel: every server
// stands where it runs, the streets show how it is reached. Connections are
// recorded, not made.
const mac = number => `52:54:00:aa:00:${number}`;
const host = (id, extra = {}) => ({id, name: id, host: `${id}.example.org`, port: 22, username: 'ops', auth_type: 'key', key_id: 'city-key',
    favorite: false, jump_host_id: null, socks_proxy_id: null, detection_state: 'detected', detected_platform: 'debian', detected_services: [], ...extra});
const proxmox = (id, items, extra = {}) => host(id, {username: 'root', detected_platform: 'proxmox', detected_virt: 'bare-metal',
    guests: {checked_at: 1797000000, items}, ...extra});
const SMALL = [
    proxmox('pve01', [
        {vmid: 101, type: 'lxc', name: 'nextcloud', status: 'running', macs: [mac(11)]},
        {vmid: 102, type: 'lxc', name: 'wiki', status: 'running', macs: [mac(12)]},
        {vmid: 103, type: 'lxc', name: 'old-mail', status: 'stopped'},
        {vmid: 201, type: 'qemu', name: 'win11', status: 'running', ips: ['192.0.2.44']},
    ]),
    host('nas'), host('web'),
    host('Team wiki', {host: '10.20.0.5', jump_host_id: 'bastion', detected_virt: 'lxc', network_cards: {checked_at: 1797000000, macs: [mac(12)]}}),
    host('intern', {host: '10.20.0.6', jump_host_id: 'bastion'}),
];
const LARGE = [
    ...[1, 2, 3].map(node => proxmox(`node-${node}`, Array.from({length: 8 * node}, (_, index) => ({vmid: 100 + index, type: index % 3 ? 'lxc' : 'qemu',
        name: `n${node}-app-${index}`, status: 'running'})))),
    ...Array.from({length: 24}, (_, index) => host(`server-${index}`)),
];

async function openCity(page, profiles, {width = 1440, height = 1000, city = true, hostClick = null} = {}) {
    await page.setViewportSize({width, height});
    await login(page, 'e2e_admin', {workspace: false});
    if (hostClick) {
        await setHostClick(page, hostClick);
        await page.reload();
        // The saved hosts of the account must not arrive after the ones of the test.
        await waitForInventory(page);
    }
    await installSshConnectTrap(page);
    await page.evaluate(items => {
        ProfileManager.keys = [{id: 'city-key', name: 'city key', usable: true}];
        JumpHostManager.setJumpHosts([{id: 'bastion', name: 'Bastion', host: '192.0.2.40', port: 22, username: 'ops', auth_type: 'key', key_id: 'city-key'}]);
        ProfileManager.setProfiles(items);
        document.getElementById('overviewNavBtn').click();
    }, profiles);
    const topology = page.locator('#odTopology');
    await topology.scrollIntoViewIfNeeded();
    if (city) await expect(topology).toHaveAttribute('data-mode', 'city');
    return topology;
}
async function setHostClick(page, value) {
    const response = await page.request.post('/api/account/preferences', {data: {overview_host_click: value}, headers: {'X-CSRFToken': await csrfToken(page)}});
    expect(response.ok()).toBe(true);
}
// The server is shared within a lane: restore the account's setting even after a failure.
test.afterEach(async ({page}) => {
    const token = await page.locator('meta[name="csrf-token"]').getAttribute('content', {timeout: 1000}).catch(() => null);
    if (token) await page.request.post('/api/account/preferences', {data: {overview_host_click: 'select'}, headers: {'X-CSRFToken': token}}).catch(() => {});
});
const house = (page, name) => page.locator('.od-city-house').filter({has: page.locator('title', {hasText: new RegExp(`^${name}$`)})});
const area = (page, name) => page.locator('#odCityAreas').getByRole('button', {name});
const info = page => page.locator('#odCityInfo');
/** A click on the ground in a corner of the drawing, where nothing stands. */
const clickGround = async page => {
    const box = await page.locator('.od-city').boundingBox();
    await page.locator('.od-city').click({position: {x: box.width - 4, y: 4}});
};

test('the city map is the default and the classic drawing stays chosen', async ({page}) => {
    const view = name => page.locator(`[data-map-view="${name}"]`);
    const topology = await openCity(page, SMALL);
    await expect(page.locator('.od-city')).toBeVisible();
    await expect(page.locator('.od-node')).toHaveCount(0);
    await expect(view('city')).toHaveAttribute('aria-pressed', 'true');
    await expect(view('classic')).toHaveAttribute('aria-pressed', 'false');
    expect(await page.evaluate(() => localStorage.getItem('webssh:overview-map-view'))).toBeNull();
    await view('classic').click();
    await expect(topology).toHaveAttribute('data-mode', 'graph');
    await expect(page.locator('.od-node')).toHaveCount(SMALL.length);
    await expect(info(page)).toBeHidden();
    await page.reload();
    await expect(view('classic')).toHaveAttribute('aria-pressed', 'true');
    await expect(topology).toHaveAttribute('data-mode', 'graph');
    await view('city').click();
    await expect(page.locator('.od-city')).toBeVisible();
    expect(await page.evaluate(() => localStorage.getItem('webssh:overview-map-view'))).toBe('city');
    await assertNoExternalRequests(page);
});

test('a server on Proxmox that is reached through a jump host stands once and shows both', async ({page}) => {
    await openCity(page, SMALL);
    // Four machines, two servers of their own and one behind the jump host.
    await expect(page.locator('.od-city-house')).toHaveCount(7);
    await expect(house(page, 'wiki')).toHaveCount(0);
    await expect(house(page, 'Team wiki')).toHaveAttribute('data-detour', 'true');
    await house(page, 'Team wiki').click();
    await expect(info(page)).toContainText('pve01 · Container 102');
    await expect(info(page).locator('.od-city-steps > span')).toHaveText(['WebSSH', 'Bastion', 'Team wiki']);
    await expect(page.locator('.od-city-line[data-on="true"]')).toHaveCount(2);
    // The selection outlives new data.
    await page.evaluate(() => ProfileManager.setProfiles(ProfileManager.profiles.map(item => ({...item, group: 'changed', name: item.id === 'nas' ? 'nas-2' : item.name}))));
    await expect(house(page, 'nas-2')).toHaveCount(1);
    await expect(house(page, 'Team wiki')).toHaveAttribute('data-selected', '');
    await page.mouse.move(2, 2);
    await info(page).getByRole('button', {name: 'Connect'}).click();
    await expect.poll(async () => (await sshAttempts(page)).map(attempt => attempt.payload.profile_id)).toEqual(['Team wiki']);
});

test('the bar offers what fits: open a container, save a machine, or say that it is off', async ({page}) => {
    await openCity(page, SMALL);
    await house(page, 'old-mail').click();
    await expect(info(page)).toContainText('Start it first, then connect');
    await expect(info(page).getByRole('button')).toHaveCount(0);
    await house(page, 'nextcloud').click();
    await expect(info(page).locator('.od-city-steps > span')).toHaveText(['WebSSH', 'pve01', 'nextcloud']);
    await info(page).getByRole('button', {name: 'Connect'}).click();
    await expect.poll(async () => (await sshAttempts(page)).map(attempt => attempt.payload)).toMatchObject([{profile_id: 'pve01', guest: 101}]);
    await page.locator('#overviewNavBtn').click();
    await house(page, 'win11').click();
    await info(page).getByRole('button', {name: 'Save as host'}).click();
    await expect(page.locator('#profileEditorName')).toHaveValue('win11');
    await expect(page.locator('#profileEditorHost')).toHaveValue('192.0.2.44');
});

test('with the setting a click connects to what can be reached and selects the rest', async ({page}) => {
    await openCity(page, SMALL, {hostClick: 'connect'});
    const attempts = async () => (await sshAttempts(page)).map(({payload}) => [payload.profile_id, payload.guest ?? null]);
    await house(page, 'nas').click();
    await expect.poll(attempts).toEqual([['nas', null]]);
    await page.locator('#overviewNavBtn').click();
    await house(page, 'nextcloud').click();
    await expect.poll(attempts).toEqual([['nas', null], ['pve01', 101]]);
    await page.locator('#overviewNavBtn').click();
    // What cannot be reached from here is selected, so its card says why.
    await house(page, 'old-mail').click();
    await expect(info(page)).toContainText('Start it first, then connect');
    await house(page, 'win11').click();
    await expect(info(page).getByRole('button', {name: 'Save as host'})).toBeVisible();
    await page.locator('[data-map-view="classic"]').click();
    await page.locator('#odTopology .od-node[data-route-host="web"] .od-node-dot').click();
    await expect.poll(attempts).toEqual([['nas', null], ['pve01', 101], ['web', null]]);
});

test('many servers become areas; one opens by a click and the ground leads back', async ({page}) => {
    await openCity(page, LARGE);
    await expect(page.locator('.od-city-plate[data-small]')).toHaveCount(4);
    await expect(area(page, /^All/)).toHaveAttribute('aria-pressed', 'true');
    await page.locator('.od-city-pill', {hasText: 'node-2'}).click();
    const open = page.locator('.od-city-plate:not([data-small])');
    await expect(open).toHaveAttribute('data-district', 'node:node-2');
    await expect(area(page, /^node-2/)).toHaveAttribute('aria-pressed', 'true');
    await expect(open.locator('.od-city-house')).toHaveCount(16);
    await house(page, 'n2-app-4').click();
    await expect(info(page)).toContainText('n2-app-4');
    await clickGround(page);
    await expect(page.locator('.od-city-plate[data-small]')).toHaveCount(4);
    await expect(area(page, /^All/)).toHaveAttribute('aria-pressed', 'true');
    await expect(info(page)).toHaveAttribute('data-filled', 'false');
});

test('servers without a route are named by their area alone', async ({page}) => {
    await openCity(page, [...LARGE, host('lost-a', {jump_host_id: 'gone'}), host('lost-b', {jump_host_id: 'gone'})], {width: 390, height: 844});
    await expect(page.locator('.od-city-pill[data-state="bad"]')).toHaveCount(1);
    await expect(page.locator('.od-city-flag')).toHaveCount(0);
});

test('an environment that is too large for a map shows the classic drawing and says so', async ({page}) => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await openCity(page, Array.from({length: 14}, (_, index) => proxmox(`node-${index}`, [])), {city: false});
    await expect(info(page)).toContainText('Too many areas or jump hosts for the city map');
    await expect(page.locator('.od-topology-svg')).toBeVisible();
    await page.getByRole('button', {name: 'Classic'}).click();
    await expect(info(page)).toBeHidden();
    await expect(page.locator('.od-topology-svg')).toBeVisible();
    expect(errors).toEqual([]);
});

test('areas work with the keyboard', async ({page}) => {
    await openCity(page, LARGE);
    await area(page, /^node-1/).focus();
    await page.keyboard.press('Enter');
    await expect(area(page, /^node-1/)).toHaveAttribute('aria-pressed', 'true');
    await expect(area(page, /^node-1/)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(area(page, /^All/)).toHaveAttribute('aria-pressed', 'true');
});

test('a host card lights the route of its server on the map', async ({page}) => {
    await openCity(page, SMALL);
    await page.locator('.od-host[data-host-id="intern"]').hover();
    await expect(house(page, 'intern')).toHaveAttribute('data-on', '');
    await expect(page.locator('.od-city-line[data-on="true"]')).toHaveCount(2);
    // Pointing at a card does not change what the bar describes.
    await expect(info(page)).toHaveAttribute('data-filled', 'false');
});

test('on a phone an area opens at full width with readable names and a bar in reach', async ({page}) => {
    await openCity(page, LARGE, {width: 390, height: 844});
    await expect(page.locator('.od-city-plate[data-small]')).toHaveCount(4);
    await page.locator('.od-city-pill', {hasText: 'node-3'}).click();
    await expect(page.locator('.od-city-house')).toHaveCount(24);
    await expect(page.locator('.od-city-plate[data-small]')).toHaveCount(0);
    // Every name keeps its size on the screen.
    const sizes = await page.locator('.od-city-name text').evaluateAll(items => items.map(item => {
        const scale = item.ownerSVGElement.getBoundingClientRect().width / item.ownerSVGElement.viewBox.baseVal.width;
        return parseFloat(getComputedStyle(item).fontSize) * item.getCTM().a / item.ownerSVGElement.getCTM().a * scale;
    }));
    expect(Math.min(...sizes)).toBeGreaterThan(11);
    await house(page, 'n3-app-1').click();
    await expect(info(page).getByRole('button', {name: 'Connect'})).toBeInViewport();
    await expect(house(page, 'n3-app-1')).toBeInViewport();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    await area(page, /^All/).click();
    await expect(page.locator('.od-city-plate[data-small]')).toHaveCount(4);
    await page.locator('[data-map-view="classic"]').click();
    await expect(page.locator('#odTopology')).toHaveAttribute('data-mode', 'list');
});

test('without motion an area opens at once', async ({page}) => {
    await page.emulateMedia({reducedMotion: 'reduce'});
    await openCity(page, LARGE);
    const before = await page.locator('.od-city-plate[data-district="own"]').getAttribute('transform');
    const after = await page.evaluate(() => {
        document.querySelector('[data-city-area="own"]').click();
        return document.querySelector('.od-city-plate[data-district="own"]').getAttribute('transform');
    });
    expect(after).not.toBe(before);
    await expect(page.locator('.od-city-plate[data-district="own"]')).toHaveAttribute('transform', after);
});

test('the map keeps its names readable in every theme', async ({page}) => {
    await openCity(page, SMALL);
    for (const theme of THEMES) {
        const contrast = await page.evaluate(name => {
            document.body.dataset.theme = name;
            const probe = document.createElement('span');
            probe.style.setProperty('transition', 'none', 'important');
            document.querySelector('.od-topology').append(probe);
            const context = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
            const luminance = variable => {
                probe.style.setProperty('color', `var(--${variable})`, 'important');
                context.fillStyle = getComputedStyle(probe).color;
                context.fillRect(0, 0, 1, 1);
                return [...context.getImageData(0, 0, 1, 1).data].slice(0, 3).map(value => value / 255)
                    .map(value => (value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4))
                    .reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
            };
            const pairs = [['ws2-text', 'city-top-front'], ['ws2-text', 'city-top-back'], ['city-quiet-name', 'city-quiet-top'], ['city-on-top', 'city-live-top'],
                ['city-on-top', 'city-bad-top'], ['od-muted', 'city-lot'], ['ws2-text', 'city-plate-left'], ['od-muted', 'city-plate-right'], ['city-gate-text', 'ws2-raised']];
            const result = Object.fromEntries(pairs.map(([text, ground]) => {
                const [light, dark] = [luminance(text), luminance(ground)].sort((a, b) => b - a);
                return [`${text} on ${ground}`, (light + 0.05) / (dark + 0.05)];
            }));
            probe.remove();
            return result;
        }, theme);
        for (const [pair, value] of Object.entries(contrast)) expect(value, `${theme}: ${pair}`).toBeGreaterThanOrEqual(4.5);
    }
});
