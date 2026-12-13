const {test,expect}=require('playwright/test');
const {login, setPageTransport, reviewScreenshot}=require('./helpers');
// The checks are about the settled layout; the last one covers the way in.
test.use({contextOptions: {reducedMotion: 'reduce'}});
// The specs answer the password endpoints themselves, as over HTTPS.
test.beforeEach(({page}) => setPageTransport(page, {reachedOverHttps: true}));
for(const width of [390,1440,3440]) test(`connection resources share list-first layout at ${width}`,async({page},info)=>{
 await page.setViewportSize({width,height:900});await login(page);
 await page.route('**/api/credentials/state',route=>route.fulfill({json:{enabled:true,credentials:[{id:'layout-password',name:'Server password',username:'operator',version:1,uses:[]}],profiles:[],legacy_vault:false}}));
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 for(const [kind,id,newId,field] of [['jump-hosts','jumpHostManagementModal','jumpResourceNew','jhNameInput'],['keys','keyManagementModal','keyResourceNew','keyNameInput'],['passwords','credentialManagementView',null,null]]){
  await page.evaluate(kind=>window.openConnectionAssetManager(kind),kind);
  const view=page.locator('#'+id);await expect(view).toBeVisible();
  if(field)await expect(page.locator('#'+field)).toBeHidden();
  for(const theme of ['glass','retro','solar','paper','noir','arctic-ice','rose-gold','cyberpunk-neon','emerald-matrix','obsidian','werkbank','volt','letterpress']){
   await page.evaluate(theme=>document.body.dataset.theme=theme,theme);
   expect(await view.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
  }
  await reviewScreenshot(page, {path:info.outputPath(kind+'-list.png'),animations:'disabled'});
  if(newId){await page.locator('#'+newId).click();await expect(page.locator('#'+field)).toBeVisible();}
  else {await view.locator('[data-credential-new]').click();await expect(view.locator('[data-credential-detail] input').first()).toBeVisible();}
  expect(await view.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
  for(const theme of ['glass','retro','solar','paper','noir','arctic-ice','rose-gold','cyberpunk-neon','emerald-matrix','obsidian','werkbank','volt','letterpress']){
   await page.evaluate(theme=>document.body.dataset.theme=theme,theme);
   expect(await view.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
  }
  if(width>1000){const editor=await view.locator(kind==='passwords'?'[data-credential-detail]':'.host-resource-editor').boundingBox();expect(editor.width).toBeGreaterThan(width===3440?1100:800);}
  await reviewScreenshot(page, {path:info.outputPath(kind+'-editor.png'),animations:'disabled'});
 }
 expect(errors).toEqual([]);
});
test('an editor that slides in shows no horizontal scrollbar on a phone', async ({page}) => {
 await page.emulateMedia({reducedMotion: 'no-preference'});
 await page.setViewportSize({width: 390, height: 844});
 await login(page);
 await page.evaluate(() => window.openConnectionAssetManager('keys'));
 await expect(page.locator('#keyManagementModal')).toBeVisible();
 const scrollable = await page.evaluate(() => {
  document.getElementById('keyResourceNew').click();
  const editor = document.querySelector('#keyManagementModal .host-resource-editor');
  const motion = editor.getAnimations().find(entry => entry.animationName === 'ws-panel-content');
  motion.pause();
  motion.currentTime = 0;
  const parents = [];
  for (let element = editor.parentElement; element; element = element.parentElement) {
   if (['auto', 'scroll'].includes(getComputedStyle(element).overflowX) && element.scrollWidth > element.clientWidth + 1) parents.push(element.id || element.className);
   if (['clip', 'hidden'].includes(getComputedStyle(element).overflowX)) break;
  }
  return parents;
 });
 expect(scrollable).toEqual([]);
});
