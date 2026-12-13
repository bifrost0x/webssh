const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, newWorkflow, pageEntered, reviewScreenshot} = require('./helpers');

test('management surfaces align with the header and the workflow editor keeps the width of the list', async ({page}, info) => {
    await login(page, 'e2e_admin', {workspace:false});
    for (const width of [1440,3440]) {
        await page.setViewportSize({width,height:1000});
        const header = await page.locator('.header-content').boundingBox();
        for (const [name, button, surface] of [
            ['hosts','#manageProfilesBtn','.primary-workspace-view-hosts'],
            ['commands','#commandLibraryBtn','.primary-workspace-view-commands'],
            ['automation','#automationNavBtn','#automationNativeView .automation-main'],
        ]) {
            await page.locator(button).click();
            await pageEntered(page);
            const panel = page.locator(surface).filter({visible:true});
            const box = await panel.boundingBox();
            expect(Math.abs(box.x-header.x), name).toBeLessThanOrEqual(1);
            expect(Math.abs(box.width-header.width), name).toBeLessThanOrEqual(1);
            expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),name).toBe(true);
            await reviewScreenshot(page, {path:info.outputPath(name+'-'+width+'.png'),animations:'disabled'});
        }
        // The editor takes the place of the list and the chosen workflow.
        const library = await page.locator('#auto-library').boundingBox();
        await newWorkflow(page);
        const editor = await page.locator('#auto-runbooks').boundingBox();
        expect(Math.abs(editor.x-library.x)).toBeLessThanOrEqual(1);
        expect(Math.abs(editor.width-library.width)).toBeLessThanOrEqual(1);
        await page.locator('#backToWorkflows').click();
        await expect(page.locator('#auto-library')).toBeVisible();
    }
    await assertNoExternalRequests(page);
});
