const {test,expect}=require('playwright/test');
const {login,assertNoExternalRequests,newWorkflow,reviewScreenshot,stepCommand}=require('./helpers');
test('workflow examples explain scope and load independent editable drafts without execution',async({page},info)=>{
 // Opens all 23 templates and captures three widths in four themes.
 test.slow();
 await login(page,'e2e_admin',{workspace:false});
 await page.route('**/api/automation/state',r=>r.fulfill({json:{enabled:true,runbooks:[],profiles:[]}}));
 await page.route('**/api/automation/runs',r=>r.fulfill({json:{runs:[]}}));await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[]}}));
 const writes=[];page.on('request',r=>{if(r.url().includes('/api/automation/')&&r.method()!=='GET')writes.push(r.url());});
 await page.goto('/automation');await expect(page.locator('#workflowStart')).toContainText('nothing runs before you have reviewed it');
 await page.evaluate(()=>new Promise(resolve=>{socket.once('command_sets_list',resolve);CommandSetManager.load();}));
 const ownSets=await page.evaluate(()=>CommandSetManager.commandSets.map(set=>({id:'set:'+set.id,title:set.name})));
 const cards=()=>page.locator('#workflowTemplates .automation-template').evaluateAll(items=>items.map(item=>({id:item.dataset.template,title:item.querySelector('strong').textContent,hint:item.querySelector('small').textContent})));
 await expect.poll(async()=>(await cards()).filter(card=>card.id.startsWith('set:')).map(({id,title})=>({id,title}))).toEqual(ownSets);
 const templates=(await cards()).filter(card=>card.id&&!card.id.startsWith('set:'));
 expect(templates).toHaveLength(23);
 for(const item of templates){
  expect(item.hint).not.toBe('');
  await newWorkflow(page,item.id);
  await expect(page.locator('#runbookName')).toHaveValue(item.title);
  await expect(stepCommand(page)).not.toHaveValue('');
  await expect(page.locator('#deleteRunbook')).toBeHidden();
  await expect(page.locator('#saveState')).toHaveText('Unsaved changes');
  await page.locator('#backToWorkflows').click();await page.locator('#promptForm button[type=submit]').click();
 }
 expect(writes).toEqual([]);
 const card=id=>page.locator(`#workflowTemplates [data-template="${id}"]`);
 await expect(card('apt-upgrade')).toContainText('Changes the selected hosts');await expect(card('disk')).not.toContainText('Changes');
 for(const width of [390,1440,3440]){
  await page.setViewportSize({width,height:1000});
  for(const theme of ['glass','paper','werkbank','arctic-ice']){
   await page.evaluate(t=>document.body.dataset.theme=t,theme);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  }
  await reviewScreenshot(page, {path:info.outputPath('workflow-start-'+width+'.png'),animations:'disabled'});
 }
 await page.evaluate(()=>window.i18n.setLanguage('de'));
 await expect(page.locator('#workflowStartTitle')).toHaveText('Was soll laufen?');
 expect(writes).toEqual([]);await assertNoExternalRequests(page);
});
