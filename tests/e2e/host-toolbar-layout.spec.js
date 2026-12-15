const {test, expect} = require('playwright/test');
const {login, openProfileManagement, panelsAtRest, assertNoExternalRequests, reviewScreenshot} = require('./helpers');

// On a tablet the column of the hosts takes 320 px of the window.
const roomy = width => (width >= 768 && width < 1024 ? width - 320 : width) > 600;

for (const width of [360, 390, 870, 1440, 3043]) {
    test(`Hosts keeps search and grouped actions reachable at ${width}px`, async ({page}, testInfo) => {
        await page.setViewportSize({width, height: width >= 1440 ? 662 : 844});
        await login(page);
        await openProfileManagement(page);
        await page.evaluate(() => new Promise(resolve => window.socket.emit('list_profiles', resolve)));
        await page.evaluate(() => {
            const template = window.ProfileManager.profiles[0];
            window.ProfileManager.setProfiles(Array.from({length: 80}, (_, index) => ({
                ...template, id: `toolbar-${index}`, name: `Toolbar host ${index}`, group: 'Toolbar fixtures', favorite: false,
            })));
        });
        const search = page.locator('#profileSearchInput');
        const actions = page.locator('#profileManagementView .management-panel-actions');
        const searchBox = await search.boundingBox();
        const actionsBox = await actions.boundingBox();
        // "New host" closes the line of the search; the menus stand between
        // them, or below both where the window is narrow.
        const newHostBox = await page.locator('#newProfileBtn').boundingBox();
        expect(Math.abs(newHostBox.y - searchBox.y)).toBeLessThanOrEqual(4);
        expect(newHostBox.x).toBeGreaterThanOrEqual(searchBox.x + searchBox.width);
        if (roomy(width)) expect(Math.abs(actionsBox.y + actionsBox.height / 2 - searchBox.y - searchBox.height / 2)).toBeLessThanOrEqual(4);
        else expect(actionsBox.y).toBeGreaterThanOrEqual(searchBox.y + searchBox.height);
        const menus = actions.locator('.management-toolbar-menu');
        await expect(menus).toHaveCount(2);
        await expect(menus.nth(0).locator('summary')).toBeInViewport();
        await expect(menus.nth(1).locator('summary')).toBeInViewport();
        await expect(page.locator('#newProfileBtn')).toBeInViewport();
        await reviewScreenshot(page, {path: testInfo.outputPath(`hosts-toolbar-${width}-default.png`)});
        const downloaded = page.waitForEvent('download');
        await menus.nth(1).locator('summary').click();
        await expect(page.locator('#importProfilesBtn')).toBeInViewport();
        await expect(page.locator('#exportProfilesBtn')).toBeInViewport();
        await page.locator('#exportProfilesBtn').click();
        expect((await downloaded).suggestedFilename()).toMatch(/^webssh-hosts\.(json|zip)$/);
        await expect(menus.nth(1)).not.toHaveAttribute('open');
        const list = page.locator('#profileManagementList');
        await list.evaluate(element => { element.scrollTop = element.scrollHeight; });
        expect(await list.evaluate(element => element.scrollTop)).toBeGreaterThan(0);
        expect((await actions.boundingBox()).y).toBe(actionsBox.y);
        await expect(page.locator('#newProfileBtn')).toBeInViewport();
        await search.fill('Toolbar host 79');
        await expect(page.locator('#profileManagementList [data-profile-card-id]')).toHaveCount(1);
        await search.fill('');
        await search.focus();
        await page.keyboard.press('Tab');
        await expect(menus.nth(0).locator('summary')).toBeFocused();
        await page.keyboard.press('Enter');
        await page.keyboard.press('Tab');
        await expect(page.locator('#profileDensityBtn')).toBeFocused();
        const menuBox = await page.locator('#profileDensityBtn').boundingBox();
        const pageBox = await page.locator('#profileManagementModal').boundingBox();
        expect(menuBox.x).toBeGreaterThanOrEqual(pageBox.x);
        expect(menuBox.x + menuBox.width).toBeLessThanOrEqual(pageBox.x + pageBox.width);
        await page.locator('#profileDensityBtn').click();
        await expect(page.locator('#profileDensityBtn')).toHaveAttribute('aria-pressed', 'true');
        await menus.nth(0).locator('summary').click();
        await page.locator('#collapseAllProfilesBtn').click();
        await expect(menus.nth(0)).not.toHaveAttribute('open');
        await page.locator('#newProfileBtn').click();
        await expect(page.locator('#profileEditorView')).toBeVisible();
        await page.locator('#cancelProfileEditorBtn').click();
        await expect(search).toBeVisible();
        await page.evaluate(() => {
            document.body.dataset.theme = 'paper';
            document.getElementById('exportProfilesBtn').textContent = 'Verbindungsmetadaten vollständig exportieren';
            document.getElementById('newProfileBtn').textContent = 'Neue gespeicherte Verbindung erstellen';
        });
        expect(await page.locator('#profileManagementView').evaluate(element => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
        await expect(page.locator('#newProfileBtn')).toBeInViewport();
        await reviewScreenshot(page, {path: testInfo.outputPath(`hosts-toolbar-${width}.png`)});
        await assertNoExternalRequests(page);
    });
}

for (const width of [360, 870, 3043]) {
    test(`Hosts resource navigation preserves Jump Hosts and Keys forms at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 662});
        await login(page);
        await openProfileManagement(page);
        await page.locator('#profileManagementModal .connection-asset-nav [data-connection-asset="jump-hosts"]').click();
        await expect(page.locator('#jumpHostManagementModal')).toBeVisible();
        await page.locator('#jumpResourceNew').click();
        await page.locator('#jhNameInput').fill('Navigation draft');
        await page.locator('#jumpHostForm button[type="submit"]').scrollIntoViewIfNeeded();
        await expect(page.locator('#jumpHostForm button[type="submit"]')).toBeInViewport();
        await panelsAtRest(page);
        expect(await page.locator('#jumpHostManagementModal .connection-asset-layout').evaluate(element => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
        await page.locator('#jumpHostManagementModal [data-connection-asset="keys"]').click();
        await expect(page.locator('#keyManagementModal')).toBeVisible();
        await page.locator('#keyResourceNew').click();
        await page.locator('#keyNameInput').fill('Key navigation draft');
        await page.locator('#keyContentInput').focus();
        await page.keyboard.press('Tab');
        await expect(page.locator('#keyManagementModal button[type="submit"]')).toBeFocused();
        await panelsAtRest(page);
        expect(await page.locator('#keyManagementModal .connection-asset-layout').evaluate(element => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
        await page.locator('#keyManagementModal [data-connection-asset="hosts"]').click();
        await expect(page.locator('#profileSearchInput')).toBeVisible();
        await expect(page.locator('#newProfileBtn')).toBeInViewport();
        const search = await page.locator('#profileSearchInput').boundingBox();
        const actions = await page.locator('#profileManagementView .management-panel-actions').boundingBox();
        if (roomy(width)) expect(actions.x).toBeGreaterThanOrEqual(search.x + search.width);
        else expect(actions.y).toBeGreaterThanOrEqual(search.y + search.height);
        await assertNoExternalRequests(page);
    });
}
