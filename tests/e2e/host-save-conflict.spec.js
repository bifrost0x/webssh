const {test,expect}=require('playwright/test');
const {login,openProfileManagement}=require('./helpers');

const shots=process.env.WEBSSH_E2E_SHOTS_DIR;

// Two windows of the same account edit one saved host.
async function signedIn(browser){
 const context=await browser.newContext({viewport:{width:1280,height:900}});
 const page=await context.newPage();
 await login(page);
 return page;
}

async function openEditor(page,id){
 await openProfileManagement(page);
 await page.evaluate(id=>window.ProfileManager.openEditor(id),id);
 await expect(page.locator('#profileEditorView')).toBeVisible();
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

// Contrast between the darkest and lightest pixel of a rendered area, read
// from a real screenshot, so unstyled text on a dark page fails.
async function renderedContrast(page,locator){
 const png=(await locator.screenshot()).toString('base64');
 return page.evaluate(async data=>{
  const image=new Image();
  image.src=`data:image/png;base64,${data}`;
  await image.decode();
  const canvas=document.createElement('canvas');
  canvas.width=image.width; canvas.height=image.height;
  const context=canvas.getContext('2d');
  context.drawImage(image,0,0);
  const pixels=context.getImageData(0,0,image.width,image.height).data;
  const channel=value=>{const c=value/255;return c<=0.03928?c/12.92:((c+0.055)/1.055)**2.4;};
  let low=1,high=0;
  for(let i=0;i<pixels.length;i+=4){
   const l=0.2126*channel(pixels[i])+0.7152*channel(pixels[i+1])+0.0722*channel(pixels[i+2]);
   low=Math.min(low,l); high=Math.max(high,l);
  }
  return (high+0.05)/(low+0.05);
 },png);
}

async function removeHost(page,id){
 await page.evaluate(id=>new Promise(resolve=>window.socket.emit('delete_profile',{profile_id:id},resolve)),id);
}

// Window a creates the host and both windows open it before either saves.
// Every sign-in costs seconds on a loaded runner, so the test signs in
// twice, not three times, and stays within its time limit.
async function saveInBothWindows(browser,name){
 const a=await signedIn(browser);
 const id=await createHost(a,name);
 await expect.poll(()=>a.evaluate(id=>window.ProfileManager.profiles.some(item=>item.id===id),id)).toBe(true);
 await openEditor(a,id);
 const b=await signedIn(browser);
 await openEditor(b,id);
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
  // A modal dialog in the middle of the page with a dimmed backdrop and
  // readable text, keyboard focus on the safe choice.
  await expect(dialog).toHaveJSProperty('open',true);
  expect(await dialog.evaluate(element=>element.matches(':modal'))).toBe(true);
  expect(await dialog.evaluate(element=>getComputedStyle(element,'::backdrop').backgroundColor)).not.toBe('rgba(0, 0, 0, 0)');
  const box=await dialog.boundingBox();
  expect(Math.abs(box.x+box.width/2-640)).toBeLessThanOrEqual(2);
  expect(box.y).toBeGreaterThan(40);
  await expect(dialog.getByRole('button',{name:'Keep editing',exact:true})).toBeFocused();
  expect(await renderedContrast(b,dialog.getByRole('heading'))).toBeGreaterThanOrEqual(4.5);
  expect(await renderedContrast(b,dialog.locator('p'))).toBeGreaterThanOrEqual(4.5);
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
  // Escape keeps editing as well.
  await b.locator('#profileEditorForm button[type="submit"]').first().click();
  await expect(dialog).toBeVisible();
  await b.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(b.locator('#profileEditorView')).toBeVisible();
  expect(await storedPort(b,id)).toBe(2201);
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
