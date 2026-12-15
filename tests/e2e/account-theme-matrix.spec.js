const {test,expect}=require('playwright/test');const {login,assertNoExternalRequests,pageEntered,openSettings,reviewScreenshot,THEMES,withoutTransitions}=require('./helpers');
// Both sides of each layout breakpoint plus a phone, a desktop and an ultrawide screen.
const sizes=[{width:360,height:740},{width:767,height:1024},{width:768,height:1024},{width:1023,height:768},{width:1024,height:768},{width:1920,height:1080},{width:3440,height:1440}];
// Checks the page as it is in every theme; call withoutTransitions first.
async function verifyThemes(page, label, screenshot) {
 for (const theme of THEMES) {
  await page.evaluate(t => { document.body.dataset.theme = t; }, theme);
  await verify(page, `${label} ${theme}`);
  if (screenshot) await screenshot(theme);
 }
}
async function verify(page, label) {
 const state = await page.evaluate(() => {
  const shown = e => e.checkVisibility({visibilityProperty:true}) && !e.closest('[hidden],[aria-hidden="true"]');
  const fields = [...document.querySelectorAll('input:not([type=hidden]),select,textarea')].filter(shown);
  const originalAuth = Boolean(document.querySelector('.auth-container')) && !document.querySelector('link[href*="design-system.css"]');
  const style = getComputedStyle(document.body);
  return {
   overflow: document.documentElement.scrollWidth > innerWidth + 1,
   outside: fields.filter(e => { const b=e.getBoundingClientRect(); return b.left < -.5 || b.right > innerWidth + .5; }).map(e=>e.id),
   font: style.fontFamily,
   originalAuth,
   scene: style.getPropertyValue(originalAuth ? '--theme-background-image-source' : '--theme-scene-image').trim(),
   headings: [...document.querySelectorAll('.auth-header h1,.admin-page-header h2')].filter(shown).map(e=>parseFloat(getComputedStyle(e).fontSize)),
  };
 });
 expect(state.overflow,label).toBe(false);
 expect(state.outside,label).toEqual([]);
 // Authentication retains its original layout but shares the bundled typeface.
 expect(state.font,label).toContain('WebSSH UI');
 expect(state.scene,label).toContain('url(');
 for (const size of state.headings) {
  expect(size,label).toBeGreaterThanOrEqual(20);
  expect(size,label).toBeLessThanOrEqual(state.originalAuth ? 28 : 26);
 }
}
const picture = (page, info, name) => theme => reviewScreenshot(page, {path: info.outputPath(`${name}-${theme}.png`), animations: 'disabled'});

for (const route of ['/login', '/register', '/change-password']) {
 test(`${route} remains coherent in every theme and size`, async ({page}, info) => {
  if (route === '/change-password') await login(page, 'e2e_admin', {workspace: false});
  await page.goto(route);
  await expect(page.locator('.auth-header h1')).toBeVisible();
  await withoutTransitions(page);
  for (const size of sizes) {
   await page.setViewportSize(size);
   await verifyThemes(page, `${route} ${size.width}`, size.width === 1920 && picture(page, info, route.slice(1)));
  }
  await assertNoExternalRequests(page);
 });
}

for (const size of sizes) {
 test(`settings sections remain coherent in every theme at ${size.width}`, async ({page}, info) => {
  await page.setViewportSize(size);
  await login(page, 'e2e_admin', {workspace: false});
  await page.goto('/settings');
  await withoutTransitions(page);
  const sections = await page.locator('.settings-center-navigation .admin-tab,.settings-subtabs .admin-tab:not([data-subtab-first])')
   .evaluateAll(buttons => buttons.map(b => b.dataset.accountSection || b.dataset.settingsSection || b.dataset.tab));
  expect(sections.length).toBeGreaterThan(0);
  for (const section of sections) {
   if (await page.locator('#settingsMobileSection').isVisible()) await page.locator('#settingsMobileSection').selectOption(section);
   else await openSettings(page, section);
   await verifyThemes(page, `${section} ${size.width}`, size.width === 1920 && section === sections.at(-1) && picture(page, info, 'admin'));
  }
  await assertNoExternalRequests(page);
 });

 test(`main workspaces retain all primary views in every theme at ${size.width}`, async ({page}, info) => {
  await page.setViewportSize(size);
  await login(page, 'e2e_admin', {workspace: false});
  await withoutTransitions(page);
  for (const [view, id] of [['overview', '#overviewNavBtn'], ['hosts', '#manageProfilesBtn'], ['files', '#fileTransferBtn'],
   ['commands', '#commandLibraryBtn'], ['workspaces', '#workspaceNavBtn']]) {
   const entry = size.width >= 768 ? id : view === 'overview' ? '.app-brand' : `.mobile-dock-item[data-mobile-view="${view}"]`;
   await page.locator(entry).click();
   await expect(page.locator('body')).toHaveAttribute('data-primary-workspace', view);
   await pageEntered(page);
   await verifyThemes(page, `${view} ${size.width}`, size.width === 1920 && (theme => theme === 'glass' && picture(page, info, view)(theme)));
  }
  await assertNoExternalRequests(page);
 });
}
