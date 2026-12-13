const {test,expect}=require('playwright/test');
const {editWorkflow,login,newWorkflow,reviewScreenshot,runOnSchedule,showWorkflow,stepCommand}=require('./helpers');
test('the editor keeps collapsed steps and hosts hidden by the search',async({page},testInfo)=>{
 await login(page,'e2e_admin',{workspace:false});
 await page.route('**/api/automation/state',route=>route.fulfill({json:{enabled:true,runbooks:[{id:'native',name:'Inventory',steps:[{name:'Identity',command:'uname -a',timeout:30},{name:'Disk',command:'df -hP',timeout:30}]}],profiles:[{id:'a',name:'Alpha',host:'alpha.invalid',username:'op',supported:true,auth_type:'password',credential_status:'ready'},{id:'b',name:'Beta',host:'beta.invalid',username:'op',supported:true,auth_type:'key'}]}}));
 let saved;
 await page.route('**/api/automation/runbooks',async route=>{saved=route.request().postDataJSON();await route.fulfill({json:{runbook:{...saved,id:'native'}}});});
 await page.route('**/api/automation/schedules',route=>route.fulfill({json:{schedules:[]}}));
 await page.route('**/api/automation/runs',route=>route.fulfill({json:{runs:[]}}));
 await page.goto('/automation');await editWorkflow(page,'Inventory');
 await expect(stepCommand(page)).toHaveValue('uname -a');
 await expect(page.locator('[data-auto-tab="credentials"]')).toHaveCount(0);
 await page.locator('.automation-step-preview').last().click();
 await expect(stepCommand(page)).toHaveValue('df -hP');
 await stepCommand(page).fill('df -h');
 await page.locator('#target-a').check();
 await page.locator('#targetSearch').fill('Beta');
 await expect(page.locator('#target-a')).toBeHidden();
 await expect(page.locator('#targetCount')).toHaveText('1');
 await expect(page.locator('#automationSummary')).toContainText('Alpha');
 await expect(stepCommand(page)).toHaveValue('df -h');
 await page.locator('#saveRunbook').click();
 await expect.poll(()=>saved?.steps?.[1]?.command).toBe('df -h');
 expect(saved.steps[0].command).toBe('uname -a');
 for(const [width,height] of [[360,560],[1280,720],[1920,1080],[3440,1440]]){
  await page.setViewportSize({width,height});
  for(const theme of ['glass','werkbank','retro','solar','paper','noir','arctic-ice','rose-gold','cyberpunk-neon','emerald-matrix','obsidian','volt','letterpress']){
   await page.evaluate(theme=>document.body.dataset.theme=theme,theme);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  }
  await page.evaluate(()=>{document.getElementById('automationNativeView').scrollTop=0;document.querySelector('.automation-main').scrollTop=0;});
  await reviewScreenshot(page, {path:testInfo.outputPath(`native-${width}.png`),fullPage:true});
 }
});

test('command library copies are independent and schedule review uses exact targets',async({page},testInfo)=>{
 await login(page,'e2e_admin',{workspace:false});
 const book={id:'native',name:'Inventory',stop_on_error:true,steps:[{name:'Identity',command:'uname -a',timeout:30}]};
 const target={id:'a',name:'Alpha',host:'alpha.invalid',username:'op',supported:true,auth_type:'password',credential_status:'ready'};
 await page.route('**/api/automation/state',r=>r.fulfill({json:{runbooks:[book],profiles:[target]}}));
 let saved,review,creation,paused=false,reviewAttempts=0;
 await page.route('**/api/automation/runbooks',async r=>{saved={...r.request().postDataJSON(),id:'native'};await r.fulfill({json:{runbook:saved}});});
 await page.route('**/api/automation/schedules/preview',async r=>{review=r.request().postDataJSON();if(++reviewAttempts===1){await r.fulfill({status:400,json:{code:'invalid_schedule'}});return;}await r.fulfill({json:{intent:'schedule-intent',confirmation:'1',expires_in:300,runbook:saved,targets:[target],next_runs:['2026-11-04T08:00:00Z']}});});
 await page.route('**/api/automation/schedules/job/pause',async r=>{paused=true;await r.fulfill({json:{schedule:{}}});});
 await page.route('**/api/automation/schedules',async r=>{if(r.request().method()==='POST'){creation=r.request().postDataJSON();await r.fulfill({json:{schedule:{id:'job'}}});}else await r.fulfill({json:{schedules:[{id:'job',name:'Inventory',runbook_id:'native',profile_ids:['a'],cron:'0 9 * * 1-5',timezone:'Europe/Berlin',enabled:!paused,last_status:paused?'cancelled':'waiting',next_due:'2026-11-04T08:00:00Z'}]}});});
 await page.route('**/api/automation/runs',route=>route.fulfill({json:{runs:[]}}));
 await page.goto('/automation');await editWorkflow(page,'Inventory');
 await page.evaluate(()=>{window.CommandLibrary={commands:[{id:'disk',name:'Disk',command:'df',parameters:'-hP'}]};window.WebSSHSecurityUI.createAccountStepUpClient=()=>({authorize:async()=>({grant:'test'}),header:()=>({'X-Test-Grant':'yes'})});});
 await page.evaluate(()=>window.dispatchEvent(new Event('languageChanged')));
 await page.locator('#toggleEditorLibrary').click();await page.locator('[data-source="command:disk"]').click();
 await expect(page.locator('#promptInput')).toHaveValue('-hP');await page.locator('#promptForm button[type="submit"]').click();
 await expect(stepCommand(page)).toHaveValue('df -hP');
 await page.evaluate(()=>window.CommandLibrary.commands[0].command='dangerous-change');
 await expect(stepCommand(page)).toHaveValue('df -hP');
 await page.locator('#target-a').check();
 await runOnSchedule(page);await page.locator('#scheduleTimezone').fill('Europe/Berlin');await page.locator('#reviewWorkspace').click();
 await expect(page.locator('#automationError')).toContainText('five-field cron');
 await expect(page.locator('#scheduleReview')).not.toBeVisible();
 await page.locator('#reviewWorkspace').click();
 await expect(page.locator('#scheduleReview')).toBeVisible();expect(review.profile_ids).toEqual(['a']);expect(saved.steps[1].command).toBe('df -hP');
 await expect(page.locator('#scheduleReviewContent')).toContainText('Europe/Berlin');
 await page.setViewportSize({width:360,height:560});
 await reviewScreenshot(page, {path:testInfo.outputPath('schedule-review-360.png'),fullPage:true});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('#scheduleConfirmation').fill('2');await page.locator('#scheduleStartForm button[type="submit"]').click();
 await expect(page.locator('#scheduleReviewError')).toBeVisible();expect(creation).toBeUndefined();
 await page.locator('#scheduleConfirmation').fill('1');await page.locator('#scheduleStartForm button[type="submit"]').click();
 await expect.poll(()=>creation?.intent).toBe('schedule-intent');expect(creation.confirmation).toBe('1');
 const schedule=page.locator('#workflowDetail .automation-schedule');await expect(schedule).toBeVisible();await schedule.getByRole('button',{name:'Pause schedule',exact:true}).click();await expect.poll(()=>paused).toBe(true);await expect(schedule).toContainText('Paused');
});

test('globally disabled Automation still permits pausing an owned schedule',async({page})=>{
 await login(page,'e2e_admin',{workspace:false});
 await page.route('**/api/automation/state',r=>r.fulfill({status:403,json:{code:'disabled'}}));
 let paused=false;
 await page.route('**/api/automation/schedules/job/pause',async r=>{paused=true;await r.fulfill({json:{schedule:{}}});});
 await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[{id:'job',name:'Paused safely',cron:'0 9 * * *',timezone:'UTC',enabled:!paused,last_status:'unknown',running:!paused}]}}));
 await page.goto('/automation');
 await expect(page.locator('#automationDisabled')).toBeVisible();
 await expect(page.locator('#auto-schedules')).toBeVisible();
 await page.locator('#scheduleList').getByRole('button',{name:'Pause schedule',exact:true}).click();
 await expect.poll(()=>paused).toBe(true);
 await expect(page.locator('#scheduleList')).toContainText('Paused');
 await expect(page.locator('#scheduleList')).toContainText('Unknown - inspect host');
 await expect(page.locator('#disabledSchedulesHint')).toContainText('do not run while automation is off');
});

test('globally disabled Automation shows no HTTPS error and no empty schedule list',async({page})=>{
 await login(page,'e2e_admin',{workspace:false});
 await page.route('**/api/automation/state',r=>r.fulfill({status:403,json:{code:'disabled'}}));
 let answer={status:403,json:{code:'https_required'}};
 await page.route('**/api/automation/schedules',r=>r.fulfill(answer));
 await page.goto('/automation');
 await expect(page.locator('#automationDisabled')).toBeVisible();
 await expect(page.locator('#auto-schedules')).toBeHidden();
 await expect(page.locator('#automationError')).toBeHidden();
 answer={json:{schedules:[]}};
 await page.evaluate(()=>window.WebSSHAutomation.activate());
 await expect(page.locator('#auto-schedules')).toBeHidden();
 await expect(page.locator('#automationError')).toBeHidden();
 await expect(page.locator('#automationDisabled')).not.toContainText('Select a workflow and targets');
});

test('native main-shell navigation retains draft and document without reloading',async({page})=>{
 await login(page,'e2e_admin',{workspace:false});
 await page.route('**/api/automation/state',r=>r.fulfill({json:{enabled:true,runbooks:[],profiles:[]}}));
 await page.route('**/api/automation/runs',r=>r.fulfill({json:{runs:[]}}));
 await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[]}}));
 let saved;
 await page.route('**/api/automation/runbooks',async r=>{saved=r.request().postDataJSON();await r.fulfill({json:{runbook:{...saved,id:'shell'}}});});
 await page.goto('/');await page.evaluate(()=>{window.nativeNavigationSentinel={id:'same-document'};});
 await page.locator('#automationNavBtn').click();
 await expect(page.locator('#automationNativeView')).toBeVisible();
 await newWorkflow(page);
 await page.locator('#runbookName').fill('Keep native draft');
 await page.locator('.automation-step [data-field="name"]').fill('Identity');
 await stepCommand(page).fill('uname -a');
 await page.locator('#overviewNavBtn').click();
 await expect(page.locator('#automationNativeView')).toBeHidden();
 await page.locator('#automationNavBtn').click();
 await expect(page.locator('#runbookName')).toHaveValue('Keep native draft');
 expect(await page.evaluate(()=>window.nativeNavigationSentinel?.id)).toBe('same-document');
 await page.locator('#saveRunbook').click();
 await expect.poll(()=>saved?.name).toBe('Keep native draft');expect(saved.steps[0].command).toBe('uname -a');
});

test('calendar controls describe and review exact schedules, preserving advanced expressions on reapproval',async({page},testInfo)=>{
 await login(page,'e2e_admin',{workspace:false});
 const book={id:'calendar',name:'Daily inventory',steps:[{name:'Identity',command:'uname -a',timeout:30}],stop_on_error:true};
 const target={id:'calendar-host',name:'Inventory host',host:'inventory.invalid',username:'op',supported:true,auth_type:'key'};
 const custom='*/17 6-20 * * 1,3,5';
 await page.route('**/api/automation/state',r=>r.fulfill({json:{runbooks:[book],profiles:[target]}}));
 await page.route('**/api/automation/runs',r=>r.fulfill({json:{runs:[]}}));
 await page.route('**/api/automation/runbooks',r=>r.fulfill({json:{runbook:{...r.request().postDataJSON(),id:'calendar'}}}));
 await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[{id:'custom-job',runbook_id:'calendar',name:'Advanced inventory',cron:custom,timezone:'Europe/Berlin',profile_ids:['calendar-host'],enabled:false}]}}));
 const previews=[];let immediatePreviews=0;
 await page.route('**/api/automation/preview',r=>{immediatePreviews++;return r.fulfill({status:400,json:{code:'invalid_request'}});});
 await page.route('**/api/automation/schedules/preview',r=>{previews.push(r.request().postDataJSON());return r.fulfill({json:{runbook:book,targets:[target],confirmation:'1',intent:'frozen',next_runs:['2026-11-05T08:20:00Z'],expires_in:300}});});
 await page.goto('/automation');
 // The editor starts with the hosts and the time of the only schedule; a second one starts from the usual time.
 await editWorkflow(page,'Daily inventory');await expect(page.locator('#target-calendar-host')).toBeChecked();await expect(page.locator('#scheduleCron')).toHaveValue(custom);
 await page.locator('#backToWorkflows').click();await page.locator('#workflowDetail').getByRole('button',{name:'Add a schedule',exact:true}).click();
 await expect(page.locator('[name=automationWhen][value=schedule]')).toBeChecked();await expect(page.locator('#target-calendar-host')).toBeChecked();await page.locator('#scheduleTimezone').fill('Europe/Berlin');
 for(const [frequency,cron] of [['hourly','17 * * * *'],['daily','20 9 * * *'],['weekdays','20 9 * * 1-5'],['weekly','20 9 * * 0'],['monthly','20 9 31 * *']]){
  await page.locator('#scheduleFrequency').selectOption(frequency);
  if(frequency==='hourly')await page.locator('#scheduleMinute').fill('17');else await page.locator('#scheduleTime').fill('09:20');
  if(frequency==='weekly')await page.locator('#scheduleWeekday').selectOption('0');
  if(frequency==='monthly')await page.locator('#scheduleMonthday').fill('31');
  await expect(page.locator('#scheduleCustomField')).toBeHidden();
  await expect(page.locator('#scheduleSummary')).toContainText('Europe/Berlin');
  await expect(page.locator('#reviewWorkspace')).toHaveText('Review schedule');
  await page.locator('#reviewWorkspace').click();
  await expect(page.locator('#scheduleReview')).toBeVisible();
  expect(previews.at(-1).cron).toBe(cron);expect(previews.at(-1).schedule_id).toBeUndefined();expect(previews.at(-1).profile_ids).toEqual(['calendar-host']);
  await expect(page.locator('#scheduleReviewContent')).toContainText('uname -a');
  await page.locator('#closeScheduleReview').click();
 }
 await page.locator('#backToWorkflows').click();
 await page.locator('#workflowDetail .automation-schedule').getByRole('button',{name:'Change',exact:true}).click();
 await expect(page.locator('#scheduleFrequency')).toHaveValue('custom');await expect(page.locator('#scheduleCron')).toHaveValue(custom);
 await page.locator('#reviewWorkspace').click();await expect(page.locator('#scheduleReview')).toBeVisible();
 expect(previews.at(-1).cron).toBe(custom);expect(previews.at(-1).schedule_id).toBe('custom-job');
 await page.locator('#closeScheduleReview').click();
 await page.evaluate(()=>window.dispatchEvent(new Event('languageChanged')));
 await expect(page.locator('#scheduleCron')).toHaveValue(custom);
 await page.locator('#reviewWorkspace').click();await expect(page.locator('#scheduleReview')).toBeVisible();
 expect(previews.at(-1).schedule_id).toBe('custom-job');await page.locator('#closeScheduleReview').click();
 await page.locator('#scheduleFrequency').selectOption('weekly');await page.locator('#scheduleTime').fill('09:20');
 for(const width of [360,1280,1920,3440]){
  await page.setViewportSize({width,height:width===360?740:1080});
  await expect(page.locator('#scheduleFrequency')).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await page.evaluate(()=>{document.getElementById('automationNativeView').scrollTop=0;document.querySelector('.automation-main').scrollTop=0;});
  await reviewScreenshot(page, {path:testInfo.outputPath(`schedule-builder-${width}.png`),fullPage:true});
 }
 await page.locator('#backToWorkflows').click();await newWorkflow(page);await page.locator('#runbookName').fill('New schedule context');
 await page.locator('.automation-step [data-field="name"]').fill('Identity');await stepCommand(page).fill('uname -a');
 await expect(page.locator('#target-calendar-host')).not.toBeChecked();await page.locator('#target-calendar-host').check();
 await runOnSchedule(page);await expect(page.locator('#scheduleFrequency')).toHaveValue('weekdays');
 await page.locator('#reviewWorkspace').click();await expect(page.locator('#scheduleReview')).toBeVisible();
 expect(previews.at(-1).schedule_id).toBeUndefined();
 expect(immediatePreviews).toBe(0);
 await page.locator('#closeScheduleReview').click();
 await page.locator('[name=automationWhen][value=once]').check();
 await expect(page.locator('#reviewWorkspace')).toHaveText('Save & review run');
 await page.locator('#reviewWorkspace').click();await expect.poll(()=>immediatePreviews).toBe(1);
});

test('execute now reviews the known hosts of a workflow and can change them',async({page},info)=>{
 await login(page,'e2e_admin',{workspace:false});
 const books=[{id:'one',name:'One',steps:[{name:'Identity',command:'id',timeout:30}]},{id:'two',name:'Two',steps:[{name:'Disk',command:'df',timeout:30}]}];
 const targets=[{id:'a',name:'Alpha',host:'alpha.invalid',username:'op',supported:true,auth_type:'key'},{id:'b',name:'Beta',host:'beta.invalid',username:'op',supported:true,auth_type:'key'}];
 const lastRun={id:'last',runbook_id:'two',name:'Two',status:'failed',created_at:new Date().toISOString(),targets:[{id:'b',name:'Beta',host:'beta.invalid',username:'op',status:'failed',steps:[{name:'Disk',status:'failed',exit_code:1,duration:1,stdout:'',stderr:''}]}]};
 await page.route('**/api/automation/state',r=>r.fulfill({json:{enabled:true,runbooks:books,profiles:targets}}));
 await page.route('**/api/automation/runs',r=>r.fulfill({json:{runs:[lastRun]}}));
 await page.route('**/api/automation/schedules',r=>r.fulfill({json:{schedules:[{id:'job',name:'One',runbook_id:'one',profile_ids:['a'],enabled:true,next_due:new Date(Date.now()+7200000).toISOString(),cron:'0 9 * * *',timezone:'UTC'}]}}));
 let starts=0;const previews=[];
 await page.route('**/api/automation/start',r=>{starts++;return r.fulfill({json:{run:{id:'run'}}});});
 await page.route('**/api/automation/runbooks',r=>r.fulfill({json:{runbook:r.request().postDataJSON()}}));
 await page.route('**/api/automation/preview',r=>{const body=r.request().postDataJSON();previews.push(body);return r.fulfill({json:{intent:'review-run',confirmation:'1',runbook:books.find(book=>book.id===body.runbook_id),targets:targets.filter(target=>body.profile_ids.includes(target.id))}});});
 await page.goto('/automation');
 const detail=page.locator('#workflowDetail'),run=detail.getByRole('button',{name:'Execute now',exact:true}),content=page.locator('#automationPreviewContent');
 // The list says what comes next or what went wrong.
 await expect(page.locator('#runbookList .automation-library-entry').filter({hasText:'One'})).toContainText('in 2 hours');
 await expect(page.locator('#runbookList .automation-library-entry').filter({hasText:'Two'})).toContainText('Failed');
 expect(await page.evaluate(()=>{
  const ids=[...document.querySelectorAll('[id]')].map(element=>element.id);
  return ids.filter((id,index)=>ids.indexOf(id)!==index);
 })).toEqual([]);
 // Hosts of the schedule; a workflow without one takes the hosts of its last run.
 await showWorkflow(page,'One');await run.click();
 await expect(content).toContainText('Alpha');await expect(content).not.toContainText('Beta');expect(previews.at(-1)).toEqual({runbook_id:'one',profile_ids:['a'],groups:[]});
 await page.locator('#closePreview').click();
 await showWorkflow(page,'Two');await expect(detail.locator('.automation-flow li')).toHaveAttribute('data-state','failed');
 await run.click();await expect(content).toContainText('Beta');
 await page.locator('#changeRunHosts').click();
 await expect(page.locator('#runPreview')).toBeHidden();await expect(page.locator('#target-b')).toBeChecked();await expect(page.locator('#target-a')).not.toBeChecked();
 await page.locator('#target-b').uncheck();await page.locator('#target-a').check();await page.locator('#reviewWorkspace').click();
 await expect(content).toContainText('Alpha');expect(previews.at(-1)).toEqual({runbook_id:'two',profile_ids:['a'],groups:[]});
 await page.locator('#closePreview').click();expect(starts).toBe(0);
 await page.locator('#backToWorkflows').click();
 for(const width of [360,1440,3440]){
  await page.setViewportSize({width,height:900});
  for(const theme of ['paper','werkbank','volt']){
   await page.evaluate(theme=>document.body.dataset.theme=theme,theme);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  }
  await reviewScreenshot(page, {path:info.outputPath(`workflow-detail-${width}.png`),fullPage:true});
 }
});
