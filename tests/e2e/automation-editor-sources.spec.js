const {test,expect}=require('playwright/test');
const {login,newWorkflow,reviewScreenshot,stepCommand}=require('./helpers');

test('editor adds commands, sets and templates without replacing the draft or executing',async({page},info)=>{
 await login(page,'e2e_admin',{workspace:false});
 await page.goto('/automation');
 await expect(page.locator('#newRunbook')).toBeVisible();
 await page.evaluate(()=>{
  Object.defineProperty(window.CommandSetManager,'commandSets',{get:()=>[{id:'own',name:'My sequence',resolved_command:'cd /tmp && pwd',parameters:[]}],set:()=>{},configurable:true});
  Object.defineProperty(window.CommandLibrary,'commands',{get:()=>[{id:'identity',name:'Identity',command:'id',parameters:''},{id:'param',name:'List path',command:'ls',parameters:'-la /tmp'}],set:()=>{},configurable:true});
  window.dispatchEvent(new Event('languageChanged'));
 });
 const writes=[];page.on('request',r=>{if(r.method()!=='GET'&&r.url().includes('/api/automation/'))writes.push(r.url());});
 await newWorkflow(page);
 await page.locator('#runbookName').fill('Preserve my draft');
 const toggle=page.locator('#toggleEditorLibrary'),source=id=>page.locator(`[data-source="${id}"]`);
 await expect(page.locator('#editorLibrary')).toBeHidden();await toggle.click();
 await expect(toggle).toHaveAttribute('aria-expanded','true');await expect(page.locator('#editorSourceSearch')).toBeFocused();
 await expect(source('command:identity').locator('code')).toHaveText('id');
 await source('command:identity').click();
 await expect(stepCommand(page)).toHaveValue('id');
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(1);
 await source('set:own').click();
 await expect(stepCommand(page)).toHaveValue('cd /tmp && pwd');
 const steps=await page.evaluate(()=>window.AutomationTemplates.list().find(template=>template.id==='services').stepCount);expect(steps).toBeGreaterThan(0);
 await source('services').click();
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(2+steps);
 await expect(page.locator('#runbookName')).toHaveValue('Preserve my draft');
 await source('command:param').click();
 await page.locator('#promptInput').fill('-la /var');await page.locator('#promptForm button[type=submit]').click();
 await expect(stepCommand(page)).toHaveValue('ls -la /var');
 await source('command:param').click();await page.locator('#promptCancel').click();
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(3+steps);
 await source('command:param').click();await page.locator('#promptInput').fill('');
 await page.locator('#promptForm button[type=submit]').click();
 await expect(page.locator('#automationPrompt')).not.toBeVisible();
 await expect(stepCommand(page)).toHaveValue('ls');
 for(const width of [390,1440,3440]){
  await page.setViewportSize({width,height:900});await page.locator('#editorLibrary').scrollIntoViewIfNeeded();
  await expect(source('command:identity')).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await reviewScreenshot(page, {path:info.outputPath('editor-sources-'+width+'.png')});
 }
 for(const theme of ['glass','werkbank','retro','solar','paper','noir','arctic-ice','rose-gold','cyberpunk-neon','emerald-matrix','obsidian','volt','letterpress']){
  await page.evaluate(t=>document.body.dataset.theme=t,theme);
  await expect(source('command:identity')).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 }
 // A prompt left open must not append to the editor after navigation.
 await source('command:param').click();
 await page.evaluate(()=>document.querySelector('[data-auto-tab="runs"]').click());
 await page.locator('#promptForm button[type=submit]').click();
 await expect(page.locator('#automationError')).toContainText('Import cancelled');
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(4+steps);
 await page.locator('[data-auto-tab="library"]').click();
 await page.setViewportSize({width:390,height:667});
 // An entire template must be rejected when it would exceed the limit.
 while(await page.locator('#runbookSteps > .automation-step').count()<19)await page.locator('#addStep').click();
 await source('services').click();
 await expect(page.locator('#automationError')).toContainText('20 steps');
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(19);
 await source('command:identity').click();
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(20);
 await source('command:identity').click();
 await expect(page.locator('#runbookSteps > .automation-step')).toHaveCount(20);
 await source('command:identity').scrollIntoViewIfNeeded();
 expect(await source('command:identity').evaluate(el=>{const r=el.getBoundingClientRect();return el.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));})).toBe(true);
 expect(writes).toEqual([]);
});

test('the editor opens its library on demand on every width',async({page},info)=>{
 await login(page,'e2e_admin',{workspace:false});await page.goto('/automation');await newWorkflow(page);
 for(const width of [390,1440,3440]){
  await page.setViewportSize({width,height:900});
  await page.locator('#toggleEditorLibrary').click();
  await expect(page.locator('#editorSources .automation-source').first()).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await reviewScreenshot(page, {path:info.outputPath('compact-editor-'+width+'.png')});
  await page.locator('#toggleEditorLibrary').click();await expect(page.locator('#editorLibrary')).toBeHidden();
 }
});

test('the step library follows the systems of the selected hosts and splits a combination into steps',async({page})=>{
 await login(page,'e2e_admin',{workspace:false});
 await page.goto('/automation');
 await newWorkflow(page);
 const select=page.locator('#editorSourceSystem'),source=id=>page.locator(`[data-source="command:${id}"]`);
 await page.locator('#toggleEditorLibrary').click();
 await expect(select.locator('option:checked')).toHaveText('All systems (none detected)');
 await expect(source('pkg-dnf-upgrade')).toHaveCount(1);
 const host=page.locator('#targetHosts input').first();
 const id=await host.getAttribute('value');
 await page.evaluate(id=>{
  Object.defineProperty(window.ProfileManager,'profiles',{get:()=>[{id,detected_platform:'ubuntu'}],set:()=>{},configurable:true});
 },id);
 await host.evaluate(input=>{input.checked=true;input.dispatchEvent(new Event('change',{bubbles:true}));});
 await expect(select.locator('option:checked')).toHaveText('Debian / Ubuntu (detected)');
 await expect(source('pkg-dnf-upgrade')).toHaveCount(0);
 await expect(source('ready-apt-update')).toHaveCount(1);
 await select.selectOption('fedora');
 await expect(source('pkg-dnf-upgrade')).toHaveCount(1);
 await expect(source('ready-apt-update')).toHaveCount(0);
 await select.selectOption('');
 await source('ready-apt-update').click();
 const steps=page.locator('#runbookSteps > .automation-step');
 await expect(steps).toHaveCount(2);
 expect(await steps.locator('textarea').evaluateAll(areas=>areas.map(area=>area.value))).toEqual(['apt update','apt upgrade -y']);
});
