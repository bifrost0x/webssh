const {test, expect} = require('playwright/test');
const {login, installSshConnectTrap, sshAttempts, assertNoExternalRequests, THEMES} = require('./helpers');

// A saved Proxmox host lists the machines read on its last connection. A
// running container opens with one click through the host. Connections are
// recorded, not made; sessions are announced by a synthetic event.
const ITEMS = [
    {vmid: 101, type: 'lxc', name: 'nextcloud', status: 'running'},
    {vmid: 102, type: 'lxc', name: 'paperless', status: 'stopped'},
    ...['jellyfin', 'pihole', 'vaultwarden', 'home-assistant-bridge', 'grafana', 'caddy', 'gitea']
        .map((name, index) => ({vmid: 103 + index, type: 'lxc', name, status: 'running'})),
    {vmid: 200, type: 'qemu', name: 'win11', status: 'running'},
];

async function openOverview(page, {width = 1440, profile = {}} = {}) {
    await page.setViewportSize({width, height: 900});
    await login(page, 'e2e_admin', {workspace: false});
    await installSshConnectTrap(page);
    await page.evaluate(([items, extra]) => {
        const usable = {id: 'guest-key', name: 'guest key', usable: true};
        ProfileManager.keys = [usable];
        ProfileManager.setProfiles([{id: 'pve', name: 'pve01', host: '192.0.2.10', port: 22, username: 'root', auth_type: 'key',
            key_id: usable.id, favorite: false, jump_host_id: null, socks_proxy_id: null, detection_state: 'detected',
            detected_platform: 'proxmox', detected_os_version: '9.1', detected_virt: 'bare-metal', detected_guests: items.length,
            detected_services: [], guests: {checked_at: Math.floor(Date.now() / 1000) - 120, items}, ...extra}]);
    }, [ITEMS, profile]);
    await expect(page.locator('#overviewHostList .od-host[data-host-id="pve"]')).toBeVisible();
}

const attempts = async page => (await sshAttempts(page)).map(attempt => attempt.payload);
const chip = (page, name) => page.getByRole('button', {name: `Open container ${name}`, exact: true});

async function announce(page, {id = 'guest-1', vmid = 101, name = 'nextcloud', request = 'reconnect_guest'} = {}) {
    await page.evaluate(session => {
        const emit = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, payload, ...rest) => (payload?.session_id === session.session_id
            ? window.socket : emit(event, payload, ...rest));
        window.socket.listeners('ssh_connected').forEach(listener => listener(session));
    }, {session_id: id, host: '192.0.2.10', port: 22, username: 'root', profile_id: 'pve', auth_type: 'key', key_id: 'guest-key',
        guest: vmid, guest_name: name, client_request_id: request, file_source: {source_id: `sftp-session:${id}`, kind: 'sftp',
            label: 'root@192.0.2.10', endpoint: '192.0.2.10:22', protocol: 'SFTP', capabilities: ['list', 'read'], security: {}}});
    await expect(page.locator(`#tab-${id}`)).toHaveCount(1);
}

test('one click on a running container connects to it through the saved host', async ({page}) => {
    await openOverview(page);
    await chip(page, 'nextcloud').click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    const [attempt] = await attempts(page);
    expect(attempt).toMatchObject({profile_id: 'pve', guest: 101, guest_name: 'nextcloud'});
    await assertNoExternalRequests(page);
});

test('the details list every machine and offer to connect only to running containers', async ({page}) => {
    await openOverview(page);
    const more = page.locator('.od-host[data-host-id="pve"] .od-app-more');
    await expect(more).toHaveText(/^\+\d+$/);
    await more.click();
    const details = page.locator('#odHostDetails');
    await expect(details.locator('.od-guest-row')).toHaveCount(ITEMS.length);
    await expect(details.locator('.od-guest-row', {hasText: 'paperless'}).getByRole('button')).toHaveCount(0);
    await expect(details.locator('.od-guest-row', {hasText: 'win11'}).getByRole('button')).toHaveCount(0);
    await expect(details.locator('.od-guest-row', {hasText: 'paperless'})).toContainText('CT 102 · stopped');
    await details.getByRole('button', {name: 'Connect gitea', exact: true}).click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0].guest).toBe(109);
});

test('the search finds a container and Enter opens it', async ({page}) => {
    await openOverview(page);
    await page.locator('#overviewSearch').fill('gitea');
    await expect(page.locator('.od-guest').first()).toHaveText(/gitea/);
    await page.locator('#overviewSearch').press('Enter');
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0].guest).toBe(109);
});

test('a host that asks for its password still opens the container', async ({page}) => {
    await openOverview(page, {profile: {auth_type: 'password', key_id: null}});
    await chip(page, 'nextcloud').click();
    await expect(page.locator('#connectionProfileContextName')).toHaveText('nextcloud · pve01');
    await page.locator('#passwordInput').fill('not-a-real-password');
    await page.locator('#connectBtn').click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0]).toMatchObject({profile_id: 'pve', guest: 101});
});

test('the form refuses to open the container on a changed address', async ({page}) => {
    await openOverview(page, {profile: {auth_type: 'password', key_id: null}});
    await chip(page, 'nextcloud').click();
    await page.locator('#connectionShowAllFields').click();
    await expect(page.locator('.post-connect-config')).toBeHidden();
    await page.locator('#hostInput').fill('192.0.2.99');
    await page.locator('#passwordInput').fill('not-a-real-password');
    await page.locator('#connectBtn').click();
    await expect(page.getByText('The container opens only through its saved host.')).toBeVisible();
    expect(await attempts(page)).toHaveLength(0);
});

test('a container tab is not its host: own name, no host tools, reconnect stays in the container', async ({page}) => {
    await openOverview(page);
    await announce(page);
    await page.locator('#workspaceNavBtn').click();
    const tab = page.locator('#tab-guest-1');
    await expect(tab.locator('.tab-host-name')).toHaveText('nextcloud');
    await expect(tab.locator('.tab-user-name')).toHaveText('pve01');
    await expect(page.locator('#contextDiagnosticsTab')).toBeDisabled();
    await page.locator('#contextFilesTab').click();
    await expect(page.locator('#sessionFilesStatus')).toContainText('runs inside a container');
    await expect(page.locator('#sessionDirectorySyncIndicator')).toBeHidden();

    await page.locator('#overviewNavBtn').click();
    const card = page.locator('.od-host[data-host-id="pve"]');
    await expect(card.locator('.od-connect')).toHaveText(/Connect/);
    // The chip of the open container leads back to its tab.
    await page.getByRole('button', {name: 'Show the open session in nextcloud', exact: true}).click();
    await expect(page.locator('#terminal-guest-1')).toBeVisible();
    expect(await attempts(page)).toHaveLength(0);

    await page.evaluate(() => window.socket.listeners('ssh_disconnected').forEach(listener => listener({session_id: 'guest-1'})));
    await page.evaluate(() => SessionManager.retryEndedSession('guest-1'));
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0]).toMatchObject({profile_id: 'pve', guest: 101, guest_name: 'nextcloud'});
});

test('container chips and rows fit a phone and can be pressed with a finger', async ({page}) => {
    await openOverview(page, {width: 390});
    const card = page.locator('.od-host[data-host-id="pve"]');
    await expect(card.locator('.od-app-more')).toHaveText(/^\+\d+$/);
    const sizes = await card.evaluate(element => {
        const bounds = element.getBoundingClientRect();
        return [...element.querySelectorAll('.od-guest:not([hidden]) button, .od-app-more:not([hidden])')].map(item => {
            const box = item.getBoundingClientRect();
            return {height: box.height, inside: box.left >= bounds.left && box.right <= bounds.right};
        });
    });
    expect(sizes.length).toBeGreaterThan(2);
    for (const size of sizes) {
        expect(size.inside).toBe(true);
        expect(size.height).toBeGreaterThanOrEqual(40);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test('container names are readable in every theme', async ({page}) => {
    await openOverview(page);
    await page.locator('.od-host[data-host-id="pve"] .od-app-more').click();
    // Colours count once they have settled.
    await page.addStyleTag({content: '*, *::before, *::after { transition: none !important; }'});
    for (const theme of THEMES) {
        const low = await page.evaluate(name => {
            applyTheme(name);
            const probe = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
            const parse = value => {
                probe.clearRect(0, 0, 1, 1);
                probe.fillStyle = value;
                probe.fillRect(0, 0, 1, 1);
                const [r, g, b, a] = probe.getImageData(0, 0, 1, 1).data;
                return {channels: [r, g, b], alpha: a / 255};
            };
            const luminance = channels => channels.map(value => value / 255)
                .map(value => (value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4))
                .reduce((sum, value, index) => sum + value * [.2126, .7152, .0722][index], 0);
            const backdrop = element => {
                const layers = [];
                for (let node = element; node; node = node.parentElement) {
                    const colour = parse(getComputedStyle(node).backgroundColor);
                    layers.unshift(colour);
                    if (colour.alpha >= 1) break;
                }
                return layers.reduce((under, {channels, alpha}) => channels.map((value, index) => value * alpha + under[index] * (1 - alpha)), [0, 0, 0]);
            };
            return [...document.querySelectorAll('.od-guest:not([hidden]) button > span:last-child, .od-guest-name, .od-guest-copy small, .od-guests-head small, .od-guest-row .od-connect')]
                .map(element => {
                    const [a, b] = [luminance(parse(getComputedStyle(element).color).channels), luminance(backdrop(element))];
                    return {text: element.textContent, ratio: (Math.max(a, b) + .05) / (Math.min(a, b) + .05)};
                }).filter(item => item.ratio < 4.5);
        }, theme);
        expect(low, theme).toEqual([]);
    }
});

test('the file manager does not offer a container, whose files it cannot reach', async ({page}) => {
    await openOverview(page);
    await announce(page);
    await page.locator('#fileTransferBtn').click();
    await expect(page.getByRole('button', {name: 'Choose connection', exact: true}).first()).toBeVisible();
    await expect(page.getByRole('button', {name: /^Open nextcloud/})).toHaveCount(0);
});

test('the host list of the workspaces shows the running containers below their host', async ({page}) => {
    await openOverview(page);
    await announce(page);
    await page.locator('#workspaceNavBtn').click();
    const list = page.locator('#shellGroups .shell-guests');
    const toggle = page.locator('#shellGroups .shell-guests-toggle');
    if (await page.locator('#toggleHostRail').getAttribute('aria-expanded') === 'false') await page.locator('#toggleHostRail').click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    // Eight run; the stopped container and the virtual machine stay in the host details.
    await expect(list.locator('.shell-guest')).toHaveCount(8);
    await expect(list.getByText('paperless')).toHaveCount(0);

    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(list).toBeHidden();
    await toggle.click();

    await list.getByRole('button', {name: 'Show the open session in nextcloud', exact: true}).click();
    expect(await attempts(page)).toHaveLength(0);
    // Choosing closes the list, as it does for a host.
    await expect(page.locator('#toggleHostRail')).toHaveAttribute('aria-expanded', 'false');
    await page.locator('#toggleHostRail').click();
    await list.getByRole('button', {name: 'Open container jellyfin', exact: true}).click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0]).toMatchObject({profile_id: 'pve', guest: 103, guest_name: 'jellyfin'});
});

test('the infrastructure drawing continues to the containers and opens them', async ({page}) => {
    await openOverview(page);
    const boxes = page.locator('#odTopology .od-guest-node');
    // Three by name, the other five behind one entry that leads to the host details.
    await expect(boxes).toHaveCount(4);
    await expect(boxes.last()).toContainText('+5');
    await boxes.last().click();
    await expect(page.locator('.od-guests')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('.od-guests')).toBeHidden();
    await expect(page.locator('#overviewHostSearch, .od input[type="search"]').first()).toHaveValue('');
    await boxes.filter({hasText: 'jellyfin'}).click();
    await expect.poll(() => attempts(page)).toHaveLength(1);
    expect((await attempts(page))[0]).toMatchObject({profile_id: 'pve', guest: 103});
});

test('a container gets the whole width: both side panels close and the host tab brings its tools back', async ({page}) => {
    await openOverview(page, {width: 1600});
    await announce(page, {id: 'host-1', vmid: null, name: null, request: 'reconnect_host'});
    await page.locator('#workspaceNavBtn').click();
    const rail = page.locator('#toggleHostRail');
    await page.locator('#contextNotesTab').click();
    await expect(page.locator('#workspace')).toHaveClass(/context-open/);
    if (await rail.getAttribute('aria-expanded') === 'false') await rail.click();

    await announce(page);
    await page.evaluate(() => SessionManager.switchSession('guest-1'));
    await expect(page.locator('#workspace')).not.toHaveClass(/context-open/);
    await expect(rail).toHaveAttribute('aria-expanded', 'false');
    // The list opens again by hand.
    await rail.click();
    await expect(rail).toHaveAttribute('aria-expanded', 'true');

    await page.evaluate(() => SessionManager.switchSession('host-1'));
    await expect(page.locator('#workspace')).toHaveClass(/context-open/);
    await expect(page.locator('#contextNotesTab')).toHaveAttribute('aria-selected', 'true');
});

test('an open container lights its whole route from WebSSH', async ({page}) => {
    await openOverview(page);
    const live = page.locator('#odTopology .od-edge-live');
    await expect(live).toHaveCount(0);
    await announce(page);
    await page.locator('#overviewNavBtn').click();
    // WebSSH to the hub, the hub to the host, the host to the container.
    await expect(live).toHaveCount(3);
    await expect(page.locator('#odTopology .od-packet[data-live="true"]').first()).toBeVisible();
});

test('a container tab is not repeated in a line below it; split panes keep their line', async ({page}) => {
    await openOverview(page);
    await announce(page);
    await announce(page, {id: 'host-1', vmid: null, name: null, request: 'reconnect_host'});
    await page.locator('#workspaceNavBtn').click();
    await page.evaluate(() => SessionManager.switchSession('guest-1'));
    const line = page.locator('.session-identity-bar[data-guest="101"]');
    await expect(line).toHaveCount(1);
    await expect(line).toBeHidden();
    await page.evaluate(() => {
        SessionManager.setSplitLayout(2);
        SessionManager.assignSessionToPane('host-1', 0);
        SessionManager.assignSessionToPane('guest-1', 1);
    });
    await expect(line).toBeVisible();
    await expect(line).toContainText('CT 101');
});
