const {test,expect}=require('playwright/test');
const {login,newWorkflow,stepCommand}=require('./helpers');

test('source search finds names and commands and keeps the draft, without execution',async({page})=>{
 await login(page,'e2e_admin',{workspace:false});await page.goto('/automation');await newWorkflow(page);await page.locator('#toggleEditorLibrary').click();
 await page.evaluate(()=>{
  Object.defineProperty(window.CommandLibrary,'commands',{get:()=>[{id:'identity',name:'Identity',command:'id',parameters:''},{id:'space',name:'Disk space',command:'df',parameters:'-h'}],configurable:true});
  window.dispatchEvent(new Event('languageChanged'));
 });
 const writes=[];page.on('request',request=>{if(request.method()!=='GET'&&request.url().includes('/api/automation/'))writes.push(request.url());});
 await page.locator('#runbookName').fill('Keep this draft');
 await page.locator('#editorSourceSearch').fill('DISK');
 await expect(page.locator('[data-source="command:space"]')).toHaveCount(1);
 await expect(page.locator('[data-source="command:identity"]')).toHaveCount(0);
 await expect(page.locator('[data-source="command:space"] code')).toHaveText('df -h');
 await page.keyboard.press('Enter');expect(writes).toEqual([]);
 await page.locator('#editorSourceSearch').fill('Identity');
 await expect(page.locator('[data-source="command:identity"]')).toHaveCount(1);
 await page.locator('[data-source="command:identity"]').click();
 await expect(stepCommand(page)).toHaveValue('id');
 await expect(page.locator('#runbookName')).toHaveValue('Keep this draft');
 await page.locator('#editorSourceSearch').fill('');
 // Commands and examples, and the own command sets when there are some.
 expect(await page.locator('#editorSources h4').count()).toBeGreaterThanOrEqual(2);
 expect(writes).toEqual([]);
});


test('result guidance is available on demand without external notification requests',async({page})=>{
 await login(page,'e2e_admin',{workspace:false});
 const notificationRequests=[];
 page.on('request',request=>{if(request.url().includes('/api/automation/notifications'))notificationRequests.push(request.url());});
 await page.goto('/automation');
 await page.locator('[data-auto-tab="runs"]').click();
 await expect(page.locator('#workflowNotifications')).toHaveCount(0);
 const help=page.locator('.automation-results-help');
 await expect(help.locator('[data-auto-i18n="retentionExplanation"]')).toBeHidden();
 await help.locator('summary').focus();await page.keyboard.press('Enter');
 await expect(help).toContainText('Only the latest 50 runs');
 await expect(help.locator('[data-auto-i18n="stepOutputExplanation"]')).toBeVisible();
 await page.locator('#refreshRuns').click();
 await expect(help).toHaveAttribute('open','');
 expect(notificationRequests).toEqual([]);
});
