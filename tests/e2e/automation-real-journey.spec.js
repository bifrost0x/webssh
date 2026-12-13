const {test,expect}=require('playwright/test');
const {login,assertNoExternalRequests,editWorkflow,newWorkflow,reviewScreenshot,stepCommand}=require('./helpers');
// The command set offers itself as a start for a workflow.
async function openFromSet(page,name){
 const card=page.locator('#workflowTemplates [data-template^="set:"]').filter({hasText:name});await expect(card).toHaveCount(1);
 await newWorkflow(page,await card.getAttribute('data-template'));
}
test('own command set through real backend SSH run and exact overview history link',async({page},info)=>{
 test.setTimeout(120000);
 await login(page,'e2e_user',{workspace:false});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.locator('#commandLibraryBtn').click();await page.locator('#commandSetsTab').click();await page.locator('#newCommandSetBtn').click();
 const name='Browser SSH workflow '+Date.now();
 await page.locator('#commandSetNameInput').fill(name);await page.locator('#addInlineCommandStepBtn').click();await page.locator('#commandSetSteps textarea').fill('id');await page.locator('#saveCommandSetBtn').click();
 await expect(page.locator('#commandSetManagementList')).toContainText(name);
 await page.locator('#automationNavBtn').click();
 await openFromSet(page,name);
 await expect(stepCommand(page)).toHaveValue('id');
 async function execute(command,status){
  await stepCommand(page).fill(command);await page.locator('#targetGroups').getByLabel('Automation lab (1)',{exact:true}).check();await page.locator('#reviewWorkspace').click();
  await expect(page.locator('#automationPreviewContent pre')).toHaveText(command);await page.locator('#runConfirmation').fill('1');await page.locator('#startRun').click();
  await expect(page.locator('#automationPrompt')).toBeVisible();if(await page.locator('#promptSelect').isVisible()){await page.locator('#promptSelect').selectOption('password');await page.locator('#promptForm button[type=submit]').click();}
  await page.locator('#promptInput').fill('browser-password');await page.locator('#promptForm button[type=submit]').click();
  await expect(page.locator('.automation-run').first()).toContainText(status,{timeout:20000});
  const id=await page.locator('.automation-run').first().getAttribute('data-run-id');return id;
 }
 const success=await execute('id','Succeeded');await page.locator('[data-auto-tab=library]').click();await editWorkflow(page,name);const failure=await execute('fail','Failed');expect(success).not.toBe(failure);
 await page.locator('#runStatusFilter').selectOption('attention');await page.locator('#runSearch').fill('no matching workflow');
 await page.locator('#overviewNavBtn').click();await expect(page.locator('#odAutomation')).toBeVisible();
 await expect(page.locator('#odActivity')).toContainText(name+' succeeded');await expect(page.locator('#odActivity')).toContainText(name+' failed');
 await page.locator(`#odAttention button[data-key="attention:run-failed:${failure}"]`).click();
 const detail=page.locator(`#runHistory > details[data-run-id="${failure}"]`);await expect(detail).toHaveAttribute('open','');await expect(detail.locator('summary').first()).toContainText('Failed');await expect(detail.locator('pre').filter({hasText:'fixture command completed'})).toBeVisible();await expect(page.locator('#runSearch')).toHaveValue('');await expect(page.locator('#runStatusFilter')).toHaveValue('');
 await reviewScreenshot(page, {path:info.outputPath('Failed-run.png')});
 expect(await page.evaluate(name=>window.CommandSetManager.commandSets.find(s=>s.name===name).resolved_command,name)).toBe('id');
 expect(errors).toEqual([]);await assertNoExternalRequests(page);
});
test('real parameterized command set imports server-quoted values and cancellation preserves the draft',async({page})=>{
 await login(page,'e2e_user',{workspace:false});
 await page.locator('#commandLibraryBtn').click();await page.locator('#commandSetsTab').click();await page.locator('#newCommandSetBtn').click();
 const name='Parameter import '+Date.now();await page.locator('#commandSetNameInput').fill(name);await page.locator('#commandSetParameterNames').fill('path');await page.locator('#addArgumentCommandStepBtn').click();await page.locator('[data-step-field="argv"]').fill('["ls", "--", "{{path}}"]');await page.locator('#saveCommandSetBtn').click();await expect(page.locator('#commandSetManagementList')).toContainText(name);
 await page.locator('#automationNavBtn').click();await openFromSet(page,name);
 const value="a'; $(id)";await page.locator('#promptInput').fill(value);await page.locator('#promptForm button[type=submit]').click();
 await expect(stepCommand(page)).toHaveValue("'ls' -- 'a'\"'\"'; $(id)'");
 await page.locator('#runbookName').fill('Keep my imported draft');await page.locator('#backToWorkflows').click();await expect(page.locator('#automationPrompt')).toBeVisible();await page.locator('#promptCancel').click();await expect(page.locator('#runbookName')).toHaveValue('Keep my imported draft');await expect(page.locator('#saveState')).toHaveText('Unsaved changes');await assertNoExternalRequests(page);
});
