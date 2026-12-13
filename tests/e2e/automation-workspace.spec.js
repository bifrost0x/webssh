const {test, expect} = require('playwright/test');
const {login, editWorkflow, newWorkflow, reviewScreenshot, stepCommand} = require('./helpers');
test('the editor keeps draft, host search and hosts while the runs are open', async ({page}) => {
    await page.setViewportSize({width:360,height:800});
    await login(page, 'e2e_admin', {workspace:false});
    await page.route('**/api/automation/state', route => route.fulfill({json:{runbooks:[],profiles:Array.from({length:50},(_,i)=>({id:`host${i}`,name:`Host ${i}`,host:`host${i}.invalid`,username:'operator',supported:true,auth_type:'password'})),enabled:true}}));
    await page.goto('/automation');
    await newWorkflow(page);
    await page.locator('#runbookName').fill('Keep this draft');
    await page.locator('#addStep').click();
    await expect(stepCommand(page)).toBeVisible();
    await page.locator('#targetSearch').fill('Host 42');
    await page.locator('#target-host42').check();
    await page.locator('[data-auto-tab="runs"]').click();
    await page.locator('[data-auto-tab="library"]').click();
    await expect(page.locator('#targetSearch')).toHaveValue('Host 42');
    await expect(page.locator('#target-host42')).toBeChecked();
    await expect(page.locator('#runbookName')).toHaveValue('Keep this draft');
    await expect(page.locator('.automation-step')).toHaveCount(2);
    await page.emulateMedia({reducedMotion:'reduce'});
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});

test('workspace sequence and target inventory fit narrow and wide themes', async ({page}, testInfo) => {
    await login(page, 'e2e_admin', {workspace:false});
    await page.route('**/api/automation/state', route => route.fulfill({json:{runbooks:[{id:'inventory',name:'System inventory',steps:[{name:'Identity and uptime',command:'uname -a && uptime',timeout:30},{name:'Disk capacity',command:'df -hP',timeout:30},{name:'Memory',command:'free -m',timeout:30}]}],profiles:Array.from({length:50},(_,i)=>({id:`host${i}`,name:`Lab server ${i}`,host:`node-${i}.internal.example`,username:'operator',group:i<10?'Lab':'Infrastructure',supported:i!==4,auth_type:i%2?'key':'password'})),enabled:true}}));
    await page.goto('/automation');
    await editWorkflow(page, 'System inventory');
    for(const width of [360,768,1280,1920,3440]) {
        await page.setViewportSize({width,height:900});
        for(const theme of ['werkbank','paper','glass']) {
            await page.evaluate(theme=>{document.body.dataset.theme=theme;},theme);
            expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
            if(theme==='werkbank') await reviewScreenshot(page, {path:testInfo.outputPath(`workspace-${width}.png`),animations:'disabled'});
        }
    }
    await page.setViewportSize({width:360,height:800});
    // The summary names what is missing and leads to it.
    await page.locator('#automationSummary .automation-summary-entry[data-done=false]').click();
    await expect(page.locator('#targetSearch')).toBeFocused();
    await expect(page.locator('#targetSearch')).toBeInViewport();
    await reviewScreenshot(page, {path:testInfo.outputPath('targets-360.png'),animations:'disabled'});
    await page.setViewportSize({width:360,height:560});
    await reviewScreenshot(page, {path:testInfo.outputPath('targets-360x560.png'),animations:'disabled'});
    await page.evaluate(() => window.i18n.setLanguage('de'));
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    await reviewScreenshot(page, {path:testInfo.outputPath('targets-de-360x560.png'),animations:'disabled'});
});
