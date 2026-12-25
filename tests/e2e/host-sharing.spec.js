const {test, expect} = require('playwright/test');
const {login, openView, csrfToken, THEMES, withoutTransitions, reviewScreenshot} = require('./helpers');

const HOUR = 3600;

async function setSharing(page, on) {
    await page.goto('/settings#host-sharing');
    const toggle = page.locator('#settingHostSharing');
    await expect(toggle).toBeEnabled();
    if (await toggle.isChecked() === on) return;
    await toggle.setChecked(on);
    await expect(page.locator('#stepUpModal')).toBeVisible();
    await page.locator('#stepUpPassword').fill('browser-password');
    await page.locator('#stepUpSubmit').click();
    await expect(page.locator('#stepUpModal')).toBeHidden();
    await expect.poll(async () => (await (await page.request.get('/admin/api/settings')).json()).host_sharing_enabled).toBe(on);
}

// The browser suite has no SSH server, so the shares themselves come from
// here; tests/e2e/lab/host-sharing.spec.js runs the whole way against one.
async function mockShares(page, shares) {
    const calls = [];
    await page.route('**/api/host-shares**', async route => {
        const request = route.request();
        if (request.method() === 'GET') return route.fulfill({json: {enabled: true, ...shares}});
        calls.push([request.method(), new URL(request.url()).pathname, request.postDataJSON(), request.headers()['x-webssh-step-up'] || '']);
        if (request.method() === 'DELETE') {
            const id = new URL(request.url()).pathname.split('/').pop();
            shares.given = shares.given.filter(share => share.id !== id);
            shares.received = shares.received.filter(share => share.id !== id);
            return route.fulfill({json: {success: true}});
        }
        if (!request.headers()['x-webssh-step-up']) {
            return route.fulfill({status: 403, json: {success: false, code: 'step_up_required', error: 'Confirm your identity.'}});
        }
        const body = request.postDataJSON();
        shares.given.push({...shares.given[0], id: `new-${body.username}`, host_id: body.host_id, recipient: body.username, state: 'active', expires_at: 0});
        return route.fulfill({json: {success: true, share: shares.given.at(-1)}});
    });
    return calls;
}

function sampleShares(hostId) {
    const now = Math.floor(Date.now() / 1000);
    const base = {name: 'Build server', host: 'build.example', port: 22, username: 'deploy', owner: 'marie', recipient: 'e2e_admin', created_at: now - HOUR};
    return {
        given: [
            {...base, id: 'g1', host_id: hostId, owner: 'e2e_admin', recipient: 'anna', state: 'active', expires_at: now + 48 * HOUR},
            {...base, id: 'g2', host_id: hostId, owner: 'e2e_admin', recipient: 'ben', state: 'changed'},
        ],
        received: [
            {...base, id: 'r1', state: 'active', expires_at: now + 48 * HOUR},
            {...base, id: 'r2', name: 'Backup vault with a long name that has to be cut', host: '', port: 0, username: '', owner: 'jonas', state: 'changed'},
        ],
    };
}

async function firstHost(page) {
    return page.evaluate(() => window.ProfileManager.profiles[0].id);
}

// The weakest contrast of the texts in an element against its background.
function readability(element) {
    const context = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
    const luminance = color => {
        context.clearRect(0, 0, 1, 1);
        context.fillStyle = color;
        context.fillRect(0, 0, 1, 1);
        const [r, g, b] = [...context.getImageData(0, 0, 1, 1).data].map(value => {
            const part = value / 255;
            return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const back = luminance(getComputedStyle(element).backgroundColor);
    return Math.min(...[...element.querySelectorAll('h3, p:not(:empty), strong, small, label > span')].map(text => {
        const front = luminance(getComputedStyle(text).color);
        return (Math.max(front, back) + 0.05) / (Math.min(front, back) + 0.05);
    }));
}

const section = page => page.locator('#profileManagementList .shared-hosts');
const dialog = page => page.locator('.host-share-dialog');

test('sharing stays out of the page until an administrator allows it, and the server refuses what cannot be shared', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    expect(await page.evaluate(() => window.HostSharing)).toBeUndefined();
    try {
        await setSharing(page, true);
        await expect(page.locator('#hostShareList')).toContainText('No host is shared.');
        await reviewScreenshot(page, {path: testInfo.outputPath('administration.png')});
        await page.goto('/');
        await expect.poll(() => page.evaluate(() => window.ProfileManager?.profilesLoaded && Boolean(window.HostSharing))).toBe(true);
        await openView(page, 'hosts');
        await page.locator('#profileManagementList .profile-inspect-button').first().click();
        await page.locator('#profileDetailView [data-profile-action="share"]').click();
        await expect(page.locator('#hostShareAccount')).toBeFocused();
        await dialog(page).getByRole('button', {name: 'Share', exact: true}).click();
        await expect(dialog(page).getByRole('alert')).toHaveText('Enter the WebSSH username of the other person.');
        await page.locator('#hostShareAccount').fill('nobody_here');
        await page.locator('#hostShareAccount').press('Enter');
        await expect(dialog(page).getByRole('alert')).toHaveText('There is no other active account with this name.');
        await page.keyboard.press('Escape');
        await expect(dialog(page)).toHaveCount(0);
        await expect(page.locator('#profileDetailView [data-profile-action="share"]')).toBeFocused();
        // A host that signs in with a password is offered the way to a key.
        await page.evaluate(() => window.ProfileManager.showProfile(window.ProfileManager.profiles.find(profile => profile.auth_type === 'password').id));
        await page.locator('#profileDetailView [data-profile-action="share"]').click();
        await dialog(page).getByRole('button', {name: 'Switch to an SSH key'}).click();
        await expect(dialog(page)).toHaveCount(0);
        await expect(page.locator('#keySetupModal')).toHaveAttribute('data-page', 'intro');
    } finally {
        await setSharing(page, false);
    }
    expect((await page.request.post('/api/host-shares', {data: {host_id: 'x', username: 'y', days: 1}, headers: {'X-CSRFToken': await csrfToken(page)}})).status()).toBe(501);
});

test('an owner shares and ends, a recipient connects and removes, in every theme and on a phone', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace: false});
    const id = await firstHost(page);
    const shares = sampleShares(id);
    const calls = await mockShares(page, shares);
    try {
        await setSharing(page, true);
        await page.goto('/');
        await expect.poll(() => page.evaluate(() => window.HostSharing?.received().length)).toBe(2);
        await openView(page, 'hosts');
        await expect(section(page).locator('.is-shared')).toHaveCount(2);
        await expect(section(page)).toContainText('deploy@build.example:22');
        await expect(section(page).locator('.is-shared').nth(1).locator('.profile-row-connect')).toHaveCount(0);

        await section(page).scrollIntoViewIfNeeded();
        await reviewScreenshot(page, {path: testInfo.outputPath('list.png')});

        await page.locator('#profileSearchInput').fill('marie');
        await expect(section(page).locator('.is-shared')).toHaveCount(1);
        await page.locator('#profileSearchInput').fill('');

        await page.evaluate(host => window.ProfileManager.showProfile(host), id);
        await expect(page.locator('#profileDetailView [data-block="sharing"]')).toContainText('anna');
        await page.locator('#profileDetailView [data-profile-action="share"]').click();
        await expect(dialog(page).locator('li')).toHaveCount(2);
        await expect(dialog(page).locator('li').nth(1)).toContainText('Paused');

        await withoutTransitions(page);
        for (const width of [1440, 390]) {
            await page.setViewportSize({width, height: 900});
            for (const theme of THEMES) {
                await page.evaluate(name => { document.body.dataset.theme = name; }, theme);
                const weakest = await dialog(page).evaluate(readability);
                expect(weakest, `${theme} ${width}`).toBeGreaterThanOrEqual(4.5);
                expect(await dialog(page).evaluate(element => element.scrollWidth <= element.clientWidth), `${theme} ${width}`).toBe(true);
                await reviewScreenshot(page, {path: testInfo.outputPath(`dialog-${theme}-${width}.png`)});
            }
        }
        await page.setViewportSize({width: 1440, height: 900});

        await page.locator('#hostShareAccount').fill('carla');
        await page.locator('#hostShareDays').selectOption('0');
        await dialog(page).getByRole('button', {name: 'Share', exact: true}).click();
        const question = page.locator('.credential-question');
        await question.locator('input').fill('browser-password');
        await question.getByRole('button', {name: 'Confirm'}).click();
        await expect(dialog(page).locator('li')).toHaveCount(3);
        expect(calls.map(([method, , body, grant]) => [method, body, Boolean(grant)])).toEqual([
            ['POST', {host_id: id, username: 'carla', days: 0}, false],
            ['POST', {host_id: id, username: 'carla', days: 0}, true],
        ]);
        await dialog(page).getByRole('button', {name: 'Stop sharing with anna'}).click();
        await page.locator('.confirm-dialog').getByRole('button', {name: 'Stop sharing', exact: true}).click();
        await expect(dialog(page).locator('li')).toHaveCount(2);
        expect(calls.at(-1).slice(0, 2)).toEqual(['DELETE', '/api/host-shares/g1']);
        await dialog(page).getByRole('button', {name: 'Close', exact: true}).click();

        await page.evaluate(() => {
            window.sharedTargets = [];
            window.connectSharedHost = data => { window.sharedTargets.push(data); return true; };
        });
        await section(page).getByRole('button', {name: 'Connect Build server'}).click();
        expect(await page.evaluate(() => window.sharedTargets)).toEqual([
            {profile_id: 'share:r1', host: 'build.example', port: 22, username: 'deploy', auth_type: 'password'}]);

        await page.setViewportSize({width: 390, height: 844});
        const phone = page.locator('#compactHosts');
        if (!await phone.isVisible()) await page.locator('[data-mobile-view="hosts"]').click();
        await expect(phone.getByRole('heading', {name: 'Shared with you'})).toBeVisible();
        await phone.getByText('Shared by marie', {exact: false}).scrollIntoViewIfNeeded();
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        await reviewScreenshot(page, {path: testInfo.outputPath('phone.png')});
        await phone.getByRole('button', {name: 'Remove Build server'}).click();
        await page.locator('.confirm-dialog').getByRole('button', {name: 'Remove', exact: true}).click();
        await expect(phone.getByText('Shared by marie', {exact: false})).toHaveCount(0);
    } finally {
        await page.setViewportSize({width: 1440, height: 900});
        await setSharing(page, false);
    }
});
