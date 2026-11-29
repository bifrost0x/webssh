const {test,expect}=require('playwright/test');
const {login,openProfileManagement}=require('./helpers');

const shots=process.env.WEBSSH_E2E_SHOTS_DIR;

// Two windows of the same account edit one saved host.
async function editor(browser,id){
 const context=await browser.newContext({viewport:{width:1280,height:900}});
 const page=await context.newPage();
 await login(page);
 await openProfileManagement(page);
 await page.evaluate(id=>window.ProfileManager.openEditor(id),id);
 await expect(page.locator('#profileEditorView')).toBeVisible();
 return page;
}

async function createHost(page,name){
 return page.evaluate(name=>new Promise(resolve=>window.socket.emit('save_profile',
  {name,host:'conflict.example.test',port:22,username:'conflict',auth_type:'password'},
  ack=>resolve(ack.profile.id))),name);
}

async function storedPort(page,id){
 return page.evaluate(id=>new Promise(resolve=>window.socket.emit('list_profiles',
  ack=>resolve(ack.profiles.find(item=>item.id===id)?.port))),id);
}

async function removeHost(page,id){
 await page.evaluate(id=>new Promise(resolve=>window.socket.emit('delete_profile',{profile_id:id},resolve)),id);
}

async function saveInBothWindows(browser,name){
 const setup=await browser.newContext();
 const first=await setup.newPage();
 await login(first);
 const id=await createHost(first,name);
 await setup.close();
 const a=await editor(browser,id);
 const b=await editor(browser,id);
 await a.locator('#profileEditorPort').fill('2201');
 await a.locator('#profileEditorForm button[type="submit"]').first().click();
 await expect(a.locator('#profileEditorView')).toBeHidden();
 expect(await storedPort(a,id)).toBe(2201);
 await b.locator('#profileEditorUsername').fill('changed-in-b');
 await b.locator('#profileEditorForm button[type="submit"]').first().click();
 return {a,b,id};
}

test('a save from a stale editor asks instead of undoing the other window',async({browser})=>{
 const {a,b,id}=await saveInBothWindows(browser,`Conflict reload ${Date.now()}`);
 try {
  const dialog=b.locator('.profile-save-conflict-dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('heading')).toHaveText('Host changed in another window');
  await expect(b.locator('.notification-error')).toHaveCount(0);
  if(shots) await b.screenshot({path:`${shots}/host-conflict-after.png`});
  expect(await storedPort(b,id)).toBe(2201);
  await dialog.getByRole('button',{name:'Reload',exact:true}).click();
  await expect(dialog).toHaveCount(0);
  await expect(b.locator('#profileEditorPort')).toHaveValue('2201');
  await expect(b.locator('#profileEditorUsername')).toHaveValue('conflict');
 } finally {
  await removeHost(a,id);
  await a.context().close();
  await b.context().close();
 }
});

test('overwrite stores the stale editor on purpose and keep editing changes nothing',async({browser})=>{
 const {a,b,id}=await saveInBothWindows(browser,`Conflict overwrite ${Date.now()}`);
 try {
  const dialog=b.locator('.profile-save-conflict-dialog');
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button',{name:'Keep editing',exact:true}).click();
  await expect(dialog).toHaveCount(0);
  await expect(b.locator('#profileEditorUsername')).toHaveValue('changed-in-b');
  expect(await storedPort(b,id)).toBe(2201);

  await b.locator('#profileEditorForm button[type="submit"]').first().click();
  await dialog.getByRole('button',{name:'Overwrite',exact:true}).click();
  await expect(b.locator('#profileEditorView')).toBeHidden();
  expect(await storedPort(b,id)).toBe(22);
 } finally {
  await removeHost(a,id);
  await a.context().close();
  await b.context().close();
 }
});
