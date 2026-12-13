const {test,expect}=require('playwright/test');
const {editHost,login,waitForInventory,openProfileManagement}=require('./helpers');
for(const width of [390,1280]){
 for(const kind of ['new','existing']){
  test(`host ${kind} draft survives workspace navigation at ${width}px`,async({page})=>{
   await page.setViewportSize({width,height:900});
   await login(page);
   const navigate=async view=>{
    if(width<768) await page.locator(`.mobile-dock-item[data-mobile-view="${view}"]`).click();
    else await page.locator(view==='hosts'?'#manageProfilesBtn':'#commandLibraryBtn').click();
   };
   await navigate('hosts');
   if(kind==='new') await page.locator('#newProfileBtn').click();
   else await editHost(page,page.getByRole('button',{name:'Usable key',exact:true}));
   const name=page.locator('#profileEditorName');
   await name.fill('Unsaved navigation draft');
   await navigate('commands');
   await expect(page.locator('body')).toHaveAttribute('data-primary-workspace','commands');
   await navigate('hosts');
   await expect(name).toBeVisible();
   await expect(name).toHaveValue('Unsaved navigation draft');
  });
 }
}

test('an unsaved role choice asks before it is discarded and a saved one shows on the card',async({page})=>{
 await page.setViewportSize({width:1280,height:900});
 await login(page);
 await page.locator('#manageProfilesBtn').click();
 await editHost(page,page.getByRole('button',{name:'Usable key',exact:true}));
 await page.locator('#profileAdvancedSettingsCard > summary').click();
 const role=page.locator('#profileEditorRole');
 await expect(role).toHaveValue('auto');
 // Both selects carry their help text as their description.
 await expect(role).toHaveAccessibleDescription('Detection keeps running; the role only changes how the host is shown.');
 await expect(page.locator('#profileEditorPlatformIcon')).toHaveAccessibleDescription(
  'Automatic checks platform facts after connecting over SSH. Choose an icon to override detection.');
 await role.selectOption('backup');
 await page.locator('#cancelProfileEditorBtn').click();
 const dialog=page.locator('.confirm-dialog');
 await expect(dialog).toBeVisible();
 await dialog.getByRole('button',{name:'Keep editing',exact:true}).click();
 await expect(role).toHaveValue('backup');
 await page.locator('#profileEditorForm button[type="submit"]').first().click();
 await expect(page.locator('#profileEditorView')).toBeHidden();
 await page.goto('/');
 await waitForInventory(page);
 const card=page.locator('#overviewHostList .od-host',{hasText:'Usable key'}).first();
 await expect(card).toHaveAttribute('data-role','backup');
 await expect(card.locator('.od-role')).toHaveText(/Backup/);
 await card.locator('[data-key^="head:"]').click();
 await expect(page.locator('#odHostDetails .od-host-profile dd').filter({hasText:/Backup/})).toHaveText(/Backup.*manual/);
});

test('leaving the page asks only while the host form has unsaved changes',async({page})=>{
 await login(page);
 const dialogs=[];
 page.on('dialog',async dialog=>{dialogs.push(dialog.type());await dialog.dismiss();});
 const reload=()=>page.evaluate(()=>setTimeout(()=>location.reload(),0));
 await openProfileManagement(page);
 await page.locator('#newProfileBtn').click();
 const name=page.locator('#profileEditorName');
 await expect(name).toBeVisible();
 // An untouched form does not ask.
 await page.reload();
 expect(dialogs).toEqual([]);

 await openProfileManagement(page);
 await page.locator('#newProfileBtn').click();
 await name.fill('Unsaved unload draft');
 await reload();
 await expect.poll(()=>dialogs).toEqual(['beforeunload']);
 await expect(name).toHaveValue('Unsaved unload draft');

 // Saved, the form no longer asks.
 await page.locator('#profileEditorHost').fill('unload.example');
 await page.locator('#profileEditorUsername').fill('unload');
 await page.locator('.profile-editor-actions').getByRole('button',{name:'Save',exact:true}).click();
 await expect(name).toBeHidden();
 await page.reload();
 expect(dialogs).toEqual(['beforeunload']);
});
