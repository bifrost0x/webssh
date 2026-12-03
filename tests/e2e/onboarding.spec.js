const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

test('tour crosses workspaces, handles small screens and saves completion', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false, tour: 'new'});
    await page.request.post('/api/account/tour', {data:{state:'new'},headers:{'X-CSRFToken':await page.locator('meta[name="csrf-token"]').getAttribute('content')}});
    await page.reload();
    await expect(page.locator('.intro-tour')).toBeVisible();
    await page.locator('.intro-tour').getByRole('button', {name:'Skip tour',exact:true}).click();
    await expect(page.locator('.intro-tour')).toHaveCount(0);
    // A skipped tour stays closed across page loads.
    const reloadedTour = page.waitForResponse(response => response.url().endsWith('/api/account/tour') && response.request().method() === 'GET');
    await page.reload();
    expect((await (await reloadedTour).json()).state).toBe('dismissed');
    await expect(page.locator('.intro-tour')).toHaveCount(0);
    await page.locator('#accountBtnHeader').click();
    await page.locator('#restartTour').click();
    const tour = page.locator('.intro-tour');
    await expect(tour).toBeVisible();
    for (let step = 0; step < 8; step++) {
        await expect(tour.locator('header span')).toHaveText(`${step + 1} / 8`);
        for (const width of [390, 1440]) {
            await page.setViewportSize({width, height: 800});
            const box = await tour.boundingBox();
            expect(box.x).toBeGreaterThanOrEqual(0);
            expect(box.x + box.width).toBeLessThanOrEqual(width);
            await expect(tour.getByRole('button', {name: step === 7 ? 'Get started' : 'Next', exact: true})).toBeInViewport();
        }
        const help = tour.getByRole('link', {name: 'Open documentation'});
        expect(await help.getAttribute('href')).toMatch(/^https:\/\/github\.com\/bifrost0x\/webssh\/wiki\//);
        if (step === 5) await expect(page.locator('body')).toHaveAttribute('data-primary-workspace', 'automation');
        if (step === 2) {
            await tour.getByRole('button', {name: 'Back', exact: true}).click();
            await expect(tour.locator('h2')).toHaveText('Hosts and credentials');
            await tour.getByRole('button', {name: 'Next', exact: true}).click();
        }
        if (step === 6) await expect(help).toHaveAttribute('href', /\/wiki\/Configuration-Reference$/);
        if (step === 5) await expect(help).toHaveAttribute('href', /\/wiki\/Automation$/);
        if (step >= 6) {
            // Plain names; the variable names stay in the details for administrators.
            await expect(tour.locator('dl').first()).not.toContainText(/_ENABLED|SESSION_COOKIE_SECURE|credentials_enabled/);
            const details = tour.locator('.intro-admin-details');
            await expect(details.locator('dl')).toBeHidden();
            await details.locator('summary').click();
            await expect(details.locator('dl')).toContainText(step === 6 ? 'credentials_enabled' : 'SESSION_COOKIE_SECURE');
        }
        if (step === 7) {
            // Whoever sees the tour has an account, so the first-account registration is closed.
            await expect(tour.locator('dl').first()).toContainText('Closed, the first account exists');
            await expect(tour.locator('.intro-admin-details dl')).toContainText('true (Closed, the first account exists)');
            await expect(tour.locator('input[type="checkbox"]')).toHaveCount(0);
            await expect(tour.getByRole('button', {name: 'Get started'})).toBeEnabled();
        }
        await tour.getByRole('button', {name: step === 7 ? 'Get started' : 'Next', exact: true}).click();
    }
    await expect(tour).toHaveCount(0);
    await page.reload();
    await expect.poll(async () => (await (await page.request.get('/api/account/tour')).json()).state).toBe('completed');
    await expect(tour).toHaveCount(0);
});

test('a failed save does not keep the tour open when it is skipped', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false, tour: 'new'});
    await page.request.post('/api/account/tour', {data:{state:'new'},headers:{'X-CSRFToken':await page.locator('meta[name="csrf-token"]').getAttribute('content')}});
    await page.reload();
    const tour = page.locator('.intro-tour');
    await expect(tour).toBeVisible();
    // An expired page or a lost connection makes the save fail.
    await page.route('**/api/account/tour', route => route.request().method() === 'POST'
        ? route.fulfill({status: 400, json: {error: 'csrf_expired'}})
        : route.continue());
    await page.keyboard.press('Escape');
    await expect(tour).toHaveCount(0);
    // Nothing was saved, so the tour comes back on the next load.
    await page.unroute('**/api/account/tour');
    await page.reload();
    await expect(tour).toBeVisible();
    await tour.getByRole('button', {name:'Skip tour',exact:true}).click();
    await expect(tour).toHaveCount(0);
});

test('a tour that cannot be loaded is reported in an in-app dialog', async ({page}) => {
    const native = [];
    page.on('dialog', async dialog => { native.push(dialog.type()); await dialog.dismiss(); });
    await login(page, 'e2e_admin', {workspace: false});
    await page.route('**/api/account/tour', route => route.request().method() === 'GET'
        ? route.fulfill({status: 503, json: {error: 'unavailable'}})
        : route.continue());
    await page.locator('#accountBtnHeader').click();
    await page.locator('#restartTour').click();
    const dialog = page.getByRole('dialog', {name: 'Could not load tour. Please try again.'});
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('button', {name: 'Close', exact: true})).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(page.locator('.intro-tour')).toHaveCount(0);
    expect(native).toEqual([]);
});
