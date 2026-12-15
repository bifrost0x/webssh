const {test, expect} = require('playwright/test');
const {login, openWorkspace, installSshConnectTrap, sshAttempts} = require('./helpers');

const KEY = 'webssh.hostRailGrouping';
const profiles = [
    {id: 'p1', name: 'pve-one', group: 'Lab', role_override: 'hypervisor', favorite: true},
    {id: 'p2', name: 'nas-one', group: 'Lab', role_override: 'storage'},
    {id: 'p3', name: 'pve-two', group: 'Edge', role_override: 'hypervisor'},
    {id: 'p4', name: 'plain', group: 'Edge', favorite: true,
        detected_services: ['grafana', 'prometheus', 'nginx', 'redis', 'loki']},
    {id: 'p5', name: 'a-rather-long-host-name-for-a-narrow-rail', group: 'Edge', role_override: 'media',
        detected_services: ['jellyfin', 'sonarr', 'radarr', 'prowlarr']},
].map(profile => ({host: `${profile.id}.example.invalid`, port: 22, username: 'demo', auth_type: 'password', ...profile}));

async function openRail(page) {
    await page.evaluate(items => {
        ProfileManager.setProfiles(items);
        SessionManager.createSession({session_id: 'rail-test', host: 'fixture.example.invalid', username: 'demo', port: 22});
    }, profiles);
    if (await page.locator('#toggleHostRail').getAttribute('aria-expanded') !== 'true') await page.locator('#toggleHostRail').click();
    await expect(page.locator('#shellGroups .shell-host').first()).toBeVisible();
}
const headings = page => page.locator('#shellGroups > details > summary > span:not(.material-icons)').allTextContents();
const hosts = page => page.locator('#shellGroups .shell-host').evaluateAll(items => items.map(item => item.getAttribute('aria-label')));

test.beforeEach(async ({page}) => {
    await page.setViewportSize({width: 1440, height: 900});
    await login(page);
    await installSshConnectTrap(page);
});

test('the rail groups by group until the role mode is chosen, and remembers the choice', async ({page}) => {
    await openRail(page);
    const radios = page.locator('.shell-grouping [role="radio"]');
    await expect(page.locator('.shell-grouping')).toHaveAttribute('role', 'radiogroup');
    await expect(radios).toHaveCount(2);
    // Targets of at least 24 by 24 CSS pixels (WCAG 2.5.8).
    for (const box of await radios.evaluateAll(items => items.map(item => item.getBoundingClientRect()))) {
        expect(box.height).toBeGreaterThanOrEqual(24);
        expect(box.width).toBeGreaterThanOrEqual(24);
    }
    await expect(radios.nth(0)).toHaveAttribute('aria-checked', 'true');
    expect(await headings(page)).toEqual(['Edge', 'Lab']);
    expect(await hosts(page)).toEqual(['a-rather-long-host-name-for-a-narrow-rail', 'plain', 'pve-two', 'nas-one', 'pve-one']);

    await radios.nth(1).click();
    await expect(radios.nth(1)).toHaveAttribute('aria-checked', 'true');
    expect(await headings(page)).toEqual(['Hypervisor', 'Storage', 'Media', 'Monitoring']);
    await expect(page.locator('#shellGroups > details[data-role="hypervisor"] .shell-host')).toHaveCount(2);
    await expect(page.locator('#shellGroups > details[data-role="media"] .shell-host[data-role="media"]')).toHaveCount(1);
    expect(await page.evaluate(key => localStorage.getItem(key), KEY)).toBe('role');

    await page.reload();
    await openWorkspace(page);
    await openRail(page);
    await expect(page.locator('.shell-grouping [data-grouping="role"]')).toHaveAttribute('aria-checked', 'true');
    expect(await headings(page)).toEqual(['Hypervisor', 'Storage', 'Media', 'Monitoring']);
    expect(await sshAttempts(page)).toEqual([]);
});

test('an invalid stored value falls back to the group mode', async ({page}) => {
    await page.evaluate(key => localStorage.setItem(key, 'sideways'), KEY);
    await page.reload();
    await openWorkspace(page);
    await openRail(page);
    await expect(page.locator('.shell-grouping [data-grouping="group"]')).toHaveAttribute('aria-checked', 'true');
    expect(await headings(page)).toEqual(['Edge', 'Lab']);
});

test('arrow keys move through the radio group and the favourites filter applies in both modes', async ({page}) => {
    await openRail(page);
    const group = page.locator('.shell-grouping [data-grouping="group"]');
    const role = page.locator('.shell-grouping [data-grouping="role"]');
    await group.focus();
    await page.keyboard.press('ArrowRight');
    await expect(role).toBeFocused();
    await expect(role).toHaveAttribute('aria-checked', 'true');
    await expect(group).toHaveAttribute('tabindex', '-1');
    await page.keyboard.press('ArrowRight');
    await expect(group).toBeFocused();
    await expect(group).toHaveAttribute('aria-checked', 'true');
    await page.keyboard.press('ArrowLeft');
    await expect(role).toBeFocused();
    await page.keyboard.press('Home');
    await expect(group).toBeFocused();
    await expect(group).toHaveAttribute('aria-checked', 'true');
    await page.keyboard.press('End');
    await expect(role).toBeFocused();
    await expect(role).toHaveAttribute('aria-checked', 'true');

    await page.evaluate(() => { document.body.dataset.hostAccessFilter = 'favorites'; window.dispatchEvent(new Event('host-access-change')); });
    expect(await headings(page)).toEqual(['Hypervisor', 'Monitoring']);
    expect(await hosts(page)).toEqual(['pve-one', 'plain']);
    await group.click();
    expect(await headings(page)).toEqual(['Edge', 'Lab']);
    expect(await hosts(page)).toEqual(['plain', 'pve-one']);
});

test('collapsing a heading in one mode leaves the other mode open', async ({page}) => {
    await openRail(page);
    await page.locator('#shellGroups > details').first().locator('summary').click();
    await expect(page.locator('#shellGroups > details').first()).not.toHaveAttribute('open', '');
    await page.locator('.shell-grouping [data-grouping="role"]').click();
    await expect(page.locator('#shellGroups > details:not([open])')).toHaveCount(0);
    await page.locator('#shellGroups > details').first().locator('summary').click();
    await page.locator('.shell-grouping [data-grouping="group"]').click();
    await expect(page.locator('#shellGroups > details:not([open])')).toHaveCount(1);
    await expect(page.locator('#shellGroups > details').first()).not.toHaveAttribute('open', '');
});

test('rows name no services, so the host name has the whole row', async ({page}) => {
    await openRail(page);
    const crowded = page.locator('#shellGroups .shell-host[aria-label="plain"]');
    await expect(crowded).toBeVisible();
    await expect(page.locator('#shellGroups .shell-host-services, #shellGroups .shell-host-service, #shellGroups .host-service-icon')).toHaveCount(0);
    // A name shorter than the rail is shown whole; only a name wider than the rail is cut.
    expect(await crowded.locator('.shell-host-name').evaluate(name => name.scrollWidth <= name.clientWidth)).toBe(true);
    const long = page.locator('#shellGroups .shell-host[aria-label^="a-rather-long"]');
    const room = await long.evaluate(row => {
        const name = row.querySelector('.shell-host-name');
        return {nameRight: name.getBoundingClientRect().right, rowRight: row.getBoundingClientRect().right};
    });
    expect(room.nameRight).toBeLessThanOrEqual(room.rowRight);
});

test('rows built inside a collapsed heading show whole names once it opens', async ({page}) => {
    await openRail(page);
    const edge = page.locator('#shellGroups > details[data-tone]').filter({hasText: 'Edge'});
    // The rail stores the collapsed heading from the toggle event, which fires after the click.
    const toggled = edge.evaluate(details => new Promise(resolve => details.addEventListener('toggle', resolve, {once: true})));
    await edge.locator('summary').click();
    await toggled;
    await expect(edge).not.toHaveAttribute('open', '');
    await page.evaluate(items => ProfileManager.setProfiles(items.map(item => ({...item}))), profiles);
    const reopened = page.locator('#shellGroups > details[data-tone]').filter({hasText: 'Edge'});
    await expect(reopened).not.toHaveAttribute('open', '');
    await reopened.locator('summary').click();
    const crowded = page.locator('#shellGroups .shell-host[aria-label="plain"]');
    await expect.poll(() => crowded.evaluate(row => {
        const name = row.querySelector('.shell-host-name');
        return {cut: name.scrollWidth > name.clientWidth, tiles: row.querySelectorAll('.shell-host-service').length};
    })).toEqual({cut: false, tiles: 0});
});

test('names are text only, the page does not overflow at 360 px and the rail stays hidden there', async ({page}) => {
    await page.setViewportSize({width: 360, height: 740});
    await page.evaluate(items => {
        ProfileManager.setProfiles([...items, {id: 'x', name: '<img src=x onerror=window.__pwn=1>', group: '<b>g</b>', host: 'x.example.invalid', port: 22, username: 'demo', auth_type: 'password'}]);
        SessionManager.createSession({session_id: 'rail-test', host: 'fixture.example.invalid', username: 'demo', port: 22});
    }, profiles);
    await expect(page.locator('#shellHostAccess')).toBeHidden();
    expect(await page.evaluate(() => window.__pwn)).toBeUndefined();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test('every rail row names its role to screen readers without a visible glyph', async ({page}) => {
    await openRail(page);
    for (const mode of [0, 1]) {
        await page.locator('.shell-grouping [role="radio"]').nth(mode).click();
        const rows = await page.locator('#shellGroups .shell-host').evaluateAll(items => items.map(item => {
            const target = document.getElementById(item.getAttribute('aria-describedby') || '');
            const box = target?.getBoundingClientRect();
            return {role: item.dataset.role, text: target?.textContent, inside: item.contains(target),
                hidden: !!box && box.width <= 1 && box.height <= 1};
        }));
        expect(rows.length).toBeGreaterThan(0);
        for (const row of rows) {
            expect(row.text, row.role).toBe({hypervisor: 'Hypervisor', storage: 'Storage', media: 'Media', monitoring: 'Monitoring', server: 'Server'}[row.role]);
            expect(row.inside).toBe(true);
            expect(row.hidden).toBe(true);
        }
    }
});

test('the Hosts switch shows the rail whenever it reports it expanded', async ({page}) => {
    await openRail(page);
    const toggle = page.locator('#toggleHostRail');
    const rail = page.locator('#shellGroups');
    for (const [width, height] of [[1440, 900], [1100, 800], [1024, 768], [1366, 600]]) {
        await page.setViewportSize({width, height});
        await expect(toggle, `${width}x${height}`).toBeVisible();
        if (await toggle.getAttribute('aria-expanded') !== 'true') await toggle.click();
        await expect(toggle).toHaveAttribute('aria-expanded', 'true');
        await expect(rail, `${width}x${height} expanded`).toBeVisible();
        // The panel slides in, so the final position is reached a moment later.
        await expect.poll(() => page.evaluate(() => {
            const groups = document.querySelector('.shell-groups').getBoundingClientRect();
            const main = document.querySelector('.main-content').getBoundingClientRect();
            const tabs = document.querySelector('.session-tabs-row').getBoundingClientRect();
            return {inside: groups.left >= 0 && groups.right <= window.innerWidth && groups.height > 100,
                clear: main.left >= groups.right - 1, wide: main.width >= 300,
                tabsOverTerminal: Math.abs(tabs.left - main.left) < 1 && Math.abs(tabs.right - main.right) < 1};
        }), {message: `${width}x${height}`}).toEqual({inside: true, clear: true, wide: true, tabsOverTerminal: true});
        await toggle.click();
        await expect(toggle).toHaveAttribute('aria-expanded', 'false');
        await expect(rail, `${width}x${height} collapsed`).toBeHidden();
        await expect.poll(() => page.evaluate(() => {
            const left = selector => document.querySelector(selector).getBoundingClientRect().left;
            // A laptop keeps the two host buttons in front of the tabs.
            const buttons = window.innerWidth < 1440 ? document.querySelector('.workspace-access-rail').getBoundingClientRect().right : left('.main-content');
            return Math.abs(left('.session-tabs-row') - buttons) < 1 && left('.main-content') <= 77;
        }), {message: `${width}x${height} collapsed`}).toBe(true);
    }
});

test('the rail closes again on Escape, on a click into the terminal and once a host is chosen', async ({page}) => {
    await openRail(page);
    const toggle = page.locator('#toggleHostRail');
    const reopen = async () => {
        await expect(toggle).toHaveAttribute('aria-expanded', 'false');
        await expect(page.locator('body')).toHaveClass(/hosts-collapsed/);
        await toggle.click();
        await expect(page.locator('#shellGroups .shell-host').first()).toBeVisible();
    };

    await page.locator('#shellGroups .shell-host').first().focus();
    await page.keyboard.press('Escape');
    await expect(toggle).toBeFocused();
    await reopen();

    await page.locator('#shellGroups summary').first().click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await page.locator('#shellGroups summary').first().click();

    await page.locator('#terminalsContainer').click({position: {x: 40, y: 40}});
    await reopen();

    await page.locator('#shellGroups .shell-host').first().click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(await page.evaluate(() => localStorage.getItem('webssh.hostRailCollapsed'))).toBe('true');
});
