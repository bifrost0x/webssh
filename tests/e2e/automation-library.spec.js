const {test,expect}=require('playwright/test');
const {editWorkflow,login,assertNoExternalRequests,reviewScreenshot,showWorkflow}=require('./helpers');
test('the workflow list selects without executing, asks before a draft is lost and deletes after a question',async({page},info)=>{
 await login(page,'e2e_admin',{workspace:false});
 let books=Array.from({length:22},(_,i)=>({id:'book-'+i,name:'Maintenance '+i,steps:[{name:'Identity',command:'id',timeout:30}],stop_on_error:true}));
 let starts=0;const deleted=[];
 await page.route('**/api/automation/state',r=>r.fulfill({json:{enabled:true,runbooks:books,profiles:[]}}));
 await page.route('**/api/automation/runs',r=>r.fulfill({json:{runs:[]}}));
 await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[]}}));
 await page.route('**/api/automation/start',r=>{starts++;return r.fulfill({json:{}});});
 await page.route('**/api/automation/runbooks/*',r=>{deleted.push(r.request().url().split('/').pop());books=books.filter(b=>b.id!==deleted.at(-1));return r.fulfill({json:{ok:true}});});
 await page.goto('/automation');
 const rows=page.locator('#runbookList .automation-library-entry'),detail=page.locator('#workflowDetail');
 await expect(rows).toHaveCount(22);
 await page.locator('#runbookSearch').fill('Maintenance 21');
 await expect(rows).toHaveCount(1);
 await showWorkflow(page,'Maintenance 21');
 await expect(rows).toHaveAttribute('aria-current','true');await expect(detail.locator('h2')).toHaveText('Maintenance 21');
 await expect(detail.locator('.automation-flow')).toContainText('Identity');await expect(detail).toContainText('It has not run yet');
 await editWorkflow(page,'Maintenance 21');
 await expect(page.locator('#runbookName')).toHaveValue('Maintenance 21');
 await page.locator('#runbookName').fill('Unsaved draft');
 // The runs keep the draft, the way back to the list asks first.
 await page.locator('[data-auto-tab=runs]').click();await page.locator('[data-auto-tab=library]').click();
 await expect(page.locator('#runbookName')).toHaveValue('Unsaved draft');
 await page.locator('#backToWorkflows').click();
 await expect(page.locator('#automationPrompt')).toBeVisible();await page.locator('#promptCancel').click();
 await expect(page.locator('#runbookName')).toHaveValue('Unsaved draft');
 await page.locator('#backToWorkflows').click();await page.locator('#promptForm button[type=submit]').click();
 // Without a schedule or an earlier run the hosts are chosen first.
 await detail.getByRole('button',{name:'Execute now',exact:true}).click();
 await expect(page.locator('#targetSearch')).toBeFocused();
 await expect(page.locator('#automationNotice')).toContainText('Choose targets');
 expect(starts).toBe(0);
 await page.locator('#backToWorkflows').click();
 const remove=detail.getByRole('button',{name:'Delete workflow',exact:true});
 await remove.click();
 await expect(page.locator('#automationPrompt')).toContainText('Maintenance 21');
 await page.locator('#promptCancel').click(); expect(deleted).toEqual([]);
 await remove.click();
 await page.locator('#promptForm button[type=submit]').click();
 await expect.poll(()=>deleted).toEqual(['book-21']);
 await page.locator('#runbookSearch').fill('');
 await expect(rows).toHaveCount(21);
 for(const width of [390,1440,3440]){
  await page.setViewportSize({width,height:900});
  for(const theme of ['glass','paper','werkbank','arctic-ice']){
   await page.evaluate(t=>document.body.dataset.theme=t,theme);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  }
  await reviewScreenshot(page, {path:info.outputPath('workflows-'+width+'.png'),animations:'disabled'});
 }
 await page.locator('#newRunbook').click();await expect(page.locator('#workflowStartTitle')).toBeFocused();
 await page.locator('#closeWorkflowStart').click();await expect(page.locator('#newRunbook')).toBeFocused();
 expect(starts).toBe(0);await assertNoExternalRequests(page);
});

test('on a narrow screen the list and the details take turns',async({page})=>{
 await page.setViewportSize({width:390,height:844});await login(page,'e2e_admin',{workspace:false});
 const books=['Alpha','Beta'].map(name=>({id:name,name,steps:[{name:'Identity',command:'id',timeout:30}],stop_on_error:true}));
 await page.route('**/api/automation/state',r=>r.fulfill({json:{enabled:true,runbooks:books,profiles:[]}}));
 await page.route('**/api/automation/runs',r=>r.fulfill({json:{runs:[]}}));await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[]}}));
 await page.goto('/automation');
 await expect(page.locator('#runbookList')).toBeVisible();await expect(page.locator('#workflowDetail')).toBeHidden();
 await showWorkflow(page,'Beta');
 await expect(page.locator('#workflowDetail h2')).toHaveText('Beta');await expect(page.locator('#runbookList')).toBeHidden();
 await page.locator('.automation-detail-back').click();
 await expect(page.locator('#workflowDetail')).toBeHidden();
 await expect(page.locator('#runbookList .automation-library-entry').filter({hasText:'Beta'})).toBeFocused();
});
