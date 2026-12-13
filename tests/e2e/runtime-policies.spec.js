const {test,expect}=require('playwright/test');
const {login,csrfToken,reviewScreenshot}=require('./helpers');
test('runtime policies save through reauthentication and explain deployment locks',async({page},testInfo)=>{
 await login(page);
 await page.request.post('/api/account/tour',{data:{state:'completed',acknowledged:true},headers:{'X-CSRFToken':await csrfToken(page)}});
 await page.goto('/settings#integrations');
 const toggle=page.locator('#runtime-server_operations_enabled');
 await expect(toggle).toBeEnabled();
 const initial=await toggle.isChecked();await toggle.setChecked(!initial);
 await expect(page.locator('#stepUpModal')).toBeVisible();
 await page.locator('#stepUpPassword').fill('browser-password');await page.locator('#stepUpSubmit').click();
 await expect(page.locator('#stepUpModal')).toBeHidden();
 await expect(toggle).toBeChecked({checked:!initial});
 await expect.poll(async()=> (await (await page.request.get('/admin/api/settings')).json()).server_operations_enabled).toBe(!initial);
 await expect(toggle).toBeEnabled();
 await page.reload();await expect(toggle).toBeChecked({checked:!initial});
 await page.route('**/admin/api/settings',async route=>{
  const response=await route.fetch();const data=await response.json();
  data.runtime_features.server_operations_enabled={enabled:false,locked:true,source:'compose',environment_key:'SERVER_OPERATIONS_ENABLED',saved_value:true,migrated:true};
  await route.fulfill({json:data});
 });
 await page.reload();await expect(toggle).toBeDisabled();
 await expect(toggle.locator('..')).toHaveAttribute('title',/SERVER_OPERATIONS_ENABLED/);
 await expect(page.locator('[data-settings-panel="integrations"]')).toContainText('SERVER_OPERATIONS_ENABLED=false');
 for(const width of [390,1440,3440]){
  await page.setViewportSize({width,height:900});
  for(const theme of ['glass','werkbank','paper','noir','solar','retro','arctic-ice','rose-gold','cyberpunk-neon','emerald-matrix','obsidian','volt','letterpress']){
   await page.evaluate(theme=>document.body.dataset.theme=theme,theme);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  }
  await toggle.locator('..').focus();
  await reviewScreenshot(page, {path:testInfo.outputPath(`policies-${width}.png`),fullPage:true});
 }
});

test('runtime feature switches state their current value in the interface language',async({page})=>{
 await login(page);
 await page.route('**/admin/api/settings',async route=>{
  if(route.request().method()!=='GET') return route.fallback();
  const response=await route.fetch();const data=await response.json();
  data.runtime_features.sftp_chmod_enabled={...data.runtime_features.sftp_chmod_enabled,enabled:false,locked:false};
  data.runtime_features.server_operations_enabled={...data.runtime_features.server_operations_enabled,enabled:true,locked:false};
  await route.fulfill({json:data});
 });
 await page.goto('/settings#integrations');
 const label=name=>page.locator(`#runtime-${name}`).locator('..').locator('span:visible');
 await expect(page.locator('#runtime-sftp_chmod_enabled')).not.toBeChecked();
 await expect(label('sftp_chmod_enabled')).toHaveText('Disabled');
 await expect(label('server_operations_enabled')).toHaveText('Enabled');
 await page.evaluate(()=>window.i18n.setLanguage('fr'));
 await expect(page.locator('[data-settings-panel="integrations"]')).toContainText('Modifier les permissions des fichiers');
 await expect(page.locator('[data-settings-panel="integrations"]')).toContainText('Opérations serveur');
 await expect(label('sftp_chmod_enabled')).toHaveText('Désactivé');
 await page.evaluate(()=>window.i18n.setLanguage('en'));
});
