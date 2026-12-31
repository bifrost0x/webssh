const {test, expect} = require('playwright/test');
const {login, openView, installSshConnectTrap, sshAttempts, reviewScreenshot} = require('./helpers');

// Machines, terminals in containers and the way from one map into another.
// Sessions and readings are announced here; connections are recorded, not made.
const edge = require('../js/fixtures/service-map/edge-01.json');
const guest = (vmid, name, more = {}) => ({vmid, type: 'lxc', name, status: 'running', ips: [], ...more});
const ITEMS = [guest(101, 'nextcloud', {ips: ['192.0.2.40']}), guest(102, 'paperless', {status: 'stopped'}),
    guest(200, 'media', {type: 'qemu', ips: ['192.0.2.50']}), guest(201, 'windows-11', {type: 'qemu', status: 'stopped'})];

const dialog = page => page.locator('.service-map-dialog');
const side = page => dialog(page).locator('.sm-side');
const tile = (page, name) => dialog(page).locator('.sm-card', {hasText: name}).first();
const press = (page, name) => side(page).getByRole('button', {name, exact: true});

async function openMap(page, {items = ITEMS, width = 1500, height = 900, session = {}} = {}) {
    await page.setViewportSize({width, height});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/');
    await expect.poll(() => page.evaluate(() => Boolean(window.ServiceMap && window.socket && window.ProfileManager?.profilesLoaded))).toBe(true);
    await installSshConnectTrap(page);
    await page.evaluate(([reply, machines, extra]) => {
        const trapped = window.socket.emit;
        window.mapRequests = [];
        window.opened = [];
        window.socket.emit = function (event, payload, ...rest) {
            if (event === 'request_service_map') {
                window.mapRequests.push(payload.session_id);
                window.setTimeout(() => rest[0]({success: true, map: reply}), 20);
                return this;
            }
            return String(payload?.session_id).startsWith('map-') ? this : trapped.call(this, event, payload, ...rest);
        };
        const key = {id: 'k', name: 'k', usable: true};
        const saved = {port: 22, username: 'root', auth_type: 'key', key_id: 'k', jump_host_id: null, socks_proxy_id: null, detected_services: []};
        window.withMachines = list => {
            window.ProfileManager.keys = [key];
            window.ProfileManager.keysLoaded = true;
            window.ProfileManager.setProfiles([
                {...saved, id: 'pve', name: 'pve01', host: '192.0.2.10', detected_platform: 'proxmox', guests: {checked_at: Date.now() / 1000 - 30, items: list}},
                {...saved, id: 'media', name: 'media', host: '192.0.2.50', detected_platform: 'debian'}]);
        };
        window.announce = (id, profile, host, more = {}) => SessionManager.createSession({session_id: id, profile_id: profile, host, port: 22, username: 'root', auth_type: 'key', key_id: 'k', ...more});
        window.withMachines(machines);
        window.announce('map-pve', 'pve', '192.0.2.10', extra);
        SessionManager.assignSessionToPane('map-pve', 0);
    }, [edge, items, session]);
    await openView(page, 'workspaces');
    await page.evaluate(() => window.ServiceMap.open('map-pve', null));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(dialog(page).locator('.sm-shine')).toHaveCount(0);
}
const attempts = async page => (await sshAttempts(page)).map(attempt => attempt.payload);

test.beforeEach(({page}) => page.setDefaultTimeout(10_000));

test('every machine of a Proxmox host stands on its map once, in every view', async ({page}, testInfo) => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await openMap(page);
    const zone = dialog(page).locator('.sm-zone.is-machine');
    await expect(zone.locator('.sm-card')).toHaveCount(4);
    await expect(zone.locator('h3')).toContainText('Machines on this host');
    // The entry that named an address leads to the machine.
    await expect(tile(page, 'nextcloud')).toContainText('nas.lab.test');
    await expect(tile(page, 'paperless')).toHaveClass(/is-off/);
    await expect(tile(page, 'paperless')).not.toHaveClass(/is-down/);
    await reviewScreenshot(page, {path: testInfo.outputPath('machines.png')});
    for (const view of ['flow', 'rings', 'list']) {
        await dialog(page).locator(`[data-view="${view}"]`).click();
        for (const id of [101, 102, 200, 201]) await expect(dialog(page).locator(`.sm-main [data-ref="node:m:${id}"]`)).toHaveCount(1);
    }
    expect(errors).toEqual([]);
});

test('a container opens through its host, a virtual machine over SSH or not at all', async ({page}) => {
    await openMap(page);
    await tile(page, 'paperless').click();
    await expect(press(page, 'Open a terminal')).toHaveCount(0);
    await expect(side(page)).toContainText('no terminal can be opened');
    await tile(page, 'windows-11').click();
    await expect(side(page)).toContainText('opens over SSH');
    await expect(press(page, 'Look inside')).toHaveCount(0);
    await tile(page, 'media').click();
    await expect(press(page, 'Connect over SSH')).toBeVisible();
    await expect(press(page, 'Save as a host')).toHaveCount(0);
    expect(await attempts(page)).toHaveLength(0);
    await tile(page, 'nextcloud').click();
    await expect(side(page)).toContainText('192.0.2.40');
    await press(page, 'Open a terminal').click();
    await expect(dialog(page)).toHaveCount(0);
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0]).toMatchObject({profile_id: 'pve', guest: 101, guest_name: 'nextcloud'});
});

test('saving a machine fills the form for a new host and saves nothing', async ({page}) => {
    await openMap(page);
    await tile(page, 'nextcloud').click();
    await press(page, 'Save as a host').click();
    await expect(dialog(page)).toHaveCount(0);
    await expect(page.locator('#profileEditorName')).toHaveValue('nextcloud');
    await expect(page.locator('#profileEditorHost')).toHaveValue('192.0.2.40');
});

test('an open terminal shows on the map, and changes arrive without a new reading', async ({page}) => {
    await openMap(page);
    await tile(page, 'nextcloud').click();
    await page.evaluate(() => window.announce('map-ct', 'pve', '192.0.2.10', {guest: 101, guest_name: 'nextcloud'}));
    await expect(tile(page, 'nextcloud')).toHaveClass(/is-live/);
    await expect(press(page, 'Go to the open terminal')).toBeVisible();
    await page.evaluate(items => window.withMachines(items), ITEMS.filter(item => item.vmid !== 102).map(item => (item.vmid === 201 ? {...item, status: 'running'} : item)));
    await expect(dialog(page).locator('.sm-zone.is-machine .sm-card')).toHaveCount(3);
    await expect(tile(page, 'windows-11')).not.toHaveClass(/is-off/);
    // The choice stays, and one that is gone ends.
    await expect(tile(page, 'nextcloud')).toHaveAttribute('aria-pressed', 'true');
    await page.evaluate(() => window.withMachines([]));
    await expect(dialog(page).locator('.sm-zone.is-machine')).toHaveCount(0);
    await expect(dialog(page).locator('.sm-card[aria-pressed="true"]')).toHaveCount(0);
    expect(await page.evaluate(() => window.mapRequests)).toEqual(['map-pve']);
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
});

test('new machine states leave the keys where they are', async ({page}) => {
    await openMap(page);
    await tile(page, 'n8n').click();
    const whatIf = side(page).getByRole('button', {name: 'What fails without this?', exact: true});
    await whatIf.focus();
    await page.evaluate(items => window.withMachines(items), ITEMS.slice(0, 2));
    await expect(dialog(page).locator('.sm-zone.is-machine .sm-card')).toHaveCount(2);
    await expect(whatIf).toBeFocused();
    // A button that is gone hands over to the way back, never to one that opens something.
    await tile(page, 'nextcloud').click();
    await press(page, 'Open a terminal').focus();
    await page.evaluate(items => window.withMachines(items), [{...ITEMS[0], status: 'stopped', ips: []}]);
    await expect(side(page).locator('.sm-back')).toBeFocused();
});

test('looking into a machine keeps the way back, and closing ends it', async ({page}) => {
    await openMap(page);
    const crumbs = dialog(page).locator('.sm-crumbs button');
    await expect(crumbs).toHaveCount(0);
    await page.evaluate(() => window.announce('map-media', 'media', '192.0.2.50'));
    await tile(page, 'media').click();
    await press(page, 'Look inside').click();
    await expect(dialog(page).locator('.sm-host')).toHaveText('media');
    await expect(crumbs).toHaveText([/pve01/]);
    await crumbs.first().click();
    await expect(dialog(page).locator('.sm-host')).toHaveText('pve01');
    await expect(crumbs).toHaveCount(0);
    await tile(page, 'media').click();
    await press(page, 'Look inside').click();
    await expect(crumbs).toHaveCount(1);
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await page.evaluate(() => window.ServiceMap.open('map-media', null));
    await expect(dialog(page)).toHaveAttribute('data-state', 'ready');
    await expect(crumbs).toHaveCount(0);
});

test('a machine without a session is connected first; a connection that fails ends the way', async ({page}) => {
    await openMap(page);
    await page.evaluate(() => {
        window.launchProfileForPane = id => { window.opened.push(id); return 'rejected'; };
    });
    await tile(page, 'media').click();
    await press(page, 'Look inside').click();
    await expect(dialog(page)).toHaveCount(0);
    expect(await page.evaluate(() => window.opened)).toEqual(['media']);
    await page.evaluate(() => { window.announce('map-media', 'media', '192.0.2.50'); window.ServiceMap.open('map-media', null); });
    await expect(dialog(page).locator('.sm-host')).toHaveText('media');
    await expect(dialog(page).locator('.sm-crumbs')).toHaveCount(0);
});

test('a running Docker container opens a terminal of its own, a stopped one does not', async ({page}) => {
    await openMap(page);
    await tile(page, 'kuma').click();
    await expect(press(page, 'Open a terminal')).toHaveCount(0);
    await expect(press(page, 'Logs and control')).toBeVisible();
    await tile(page, 'n8n').click();
    await press(page, 'Open a terminal').click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    const [payload] = await attempts(page);
    expect(payload).toMatchObject({profile_id: 'pve', guest: 'n8n'});
    for (const name of ['use_tmux', 'use_herdr', 'startup_commands']) expect(payload[name], name).toBeFalsy();
    await page.evaluate(() => window.announce('map-n8n', 'pve', '192.0.2.10', {guest: 'n8n', guest_name: 'n8n'}));
    // The tab is no session of the host, and the map finds it again.
    await expect(page.locator('#tab-map-n8n')).toContainText('n8n');
    expect(await page.evaluate(() => window.ServiceMap.available('map-n8n'))).toBe(false);
    await page.evaluate(() => window.ServiceMap.open('map-pve', null));
    await tile(page, 'n8n').click();
    await press(page, 'Go to the open terminal').click();
    await expect.poll(() => page.evaluate(() => SessionManager.getWorkspaceSession())).toBe('map-n8n');
    expect(await attempts(page)).toHaveLength(1);
});

test('a container of a session without a saved host opens through the form, on the same server only', async ({page}) => {
    await openMap(page, {session: {profile_id: null, host: '192.0.2.77', auth_type: 'password', key_id: null}});
    await tile(page, 'n8n').click();
    await press(page, 'Open a terminal').click();
    const form = page.locator('#connectionModal');
    await expect(form).toBeVisible();
    await expect(page.locator('#hostInput')).toHaveValue('192.0.2.77');
    await page.locator('#passwordInput').fill('synthetic');
    await page.locator('#hostInput').fill('192.0.2.78');
    await page.locator('#connectBtn').click();
    await expect(page.locator('.toast, .notification').filter({hasText: 'container'}).first()).toBeVisible();
    expect(await attempts(page)).toHaveLength(0);
    await page.locator('#hostInput').fill('192.0.2.77');
    await page.locator('#connectBtn').click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    const [payload] = await attempts(page);
    expect(payload).toMatchObject({host: '192.0.2.77', guest: 'n8n'});
    expect(payload.profile_id || null).toBeNull();
    for (const name of ['use_tmux', 'use_herdr', 'startup_commands', 'replacement_of']) expect(payload[name], name).toBeFalsy();
});

test('the containers of a shared host offer no terminal', async ({page}) => {
    await openMap(page, {session: {profile_id: 'share:7'}});
    await tile(page, 'n8n').click();
    await expect(side(page)).toContainText('n8nio/n8n');
    await expect(press(page, 'Open a terminal')).toHaveCount(0);
});

test('a phone shows the machines and their buttons', async ({page}) => {
    await openMap(page, {width: 390, height: 844});
    await tile(page, 'nextcloud').click();
    const open = press(page, 'Open a terminal');
    await expect(open).toBeVisible();
    expect((await open.boundingBox()).height).toBeGreaterThanOrEqual(42);
    expect(await dialog(page).evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
});

test('every view says in words that a machine is off or has an open terminal', async ({page}) => {
    await openMap(page);
    await page.evaluate(() => window.announce('map-ct', 'pve', '192.0.2.10', {guest: 101, guest_name: 'nextcloud'}));
    for (const view of ['zones', 'flow', 'rings']) {
        await dialog(page).locator(`[data-view="${view}"]`).click();
        const card = id => dialog(page).locator(`.sm-main [data-ref="node:m:${id}"]`);
        await expect(card(102)).toHaveAccessibleName(/Stopped/);
        await expect(card(102)).toContainText('Stopped');
        await expect(card(101)).toHaveAccessibleName(/Terminal open/);
    }
});

test('the line below which nothing leads in stands under the machines', async ({page}) => {
    await openMap(page);
    const [machines, wall] = await Promise.all(['.sm-zone.is-machine', '.sm-wall.is-inner'].map(part => dialog(page).locator(part).boundingBox()));
    expect(machines.y + machines.height).toBeLessThanOrEqual(wall.y + 1);
});

test('one button leads, and the logs open whichever tab is in front', async ({page}) => {
    await openMap(page);
    await tile(page, 'nextcloud').click();
    await expect(side(page).locator('.btn-primary')).toHaveCount(1);
    await press(page, 'Back to the overview').click();
    await tile(page, 'n8n').click();
    await expect(side(page).locator('.btn-primary')).toHaveCount(1);
    await page.evaluate(() => {
        window.announce('map-other', 'media', '192.0.2.50');
        SessionManager.switchSession('map-other');
    });
    await press(page, 'Logs and control').click();
    await expect(page.getByRole('dialog').filter({hasText: 'n8n'}).first()).toBeVisible();
    expect(await page.evaluate(() => SessionManager.activeSessionId)).toBe('map-pve');
    await expect(page.locator('body')).not.toContainText('The active session changed');
});

test('the way back fits a phone, however long the name of the host is', async ({page}) => {
    await openMap(page, {width: 390, height: 800});
    await page.evaluate(() => window.announce('map-media', 'media', '192.0.2.50'));
    await tile(page, 'media').click();
    await dialog(page).locator('.sm-host').evaluate(element => { element.textContent = 'a-very-long-host-name-'.repeat(4); });
    await press(page, 'Look inside').click();
    await expect(dialog(page).locator('.sm-crumbs .btn')).toHaveAttribute('title', /a-very-long/);
    const right = await dialog(page).locator('.sm-crumbs .btn').evaluate(element => element.getBoundingClientRect().right);
    expect(right).toBeLessThanOrEqual(390);
    const box = await dialog(page).locator('.sm-close').boundingBox();
    expect(box.x + box.width).toBeLessThanOrEqual(390);
});
