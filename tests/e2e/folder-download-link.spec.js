const {test,expect}=require('playwright/test');
const {login}=require('./helpers');

const shots=process.env.WEBSSH_E2E_SHOTS_DIR;

// The folder download of a source whose server refuses the folder for a
// symbolic link. The server's answers are replayed in the page, so no SSH
// server is needed: prepare_transfer succeeds, the download request fails
// and transfer_finished reports the failure as the Go server sends it.
async function refusedDownload(page,failure){
 await page.setViewportSize({width:1280,height:900});
 await page.route('**/e2e-folder-download',route=>route.fulfill({status:500,contentType:'application/json',body:JSON.stringify(failure)}));
 await login(page);
 await page.evaluate(failure=>{
  openFileManager();
  const manager=window.sftpFileManager;
  manager.closeSourceLauncher();
  const original=window.socket.emit.bind(window.socket);
  window.socket.emit=(event,payload,...rest)=>{
   if(event==='prepare_transfer'){
    const ack=rest.find(item=>typeof item==='function');
    ack({success:true,transfer_id:'zip-link',url:'/e2e-folder-download'});
    setTimeout(()=>window.socket.listeners('transfer_finished').forEach(listener=>listener({transfer_id:'zip-link',status:'failed',...failure})),50);
    return window.socket;
   }
   return original(event,payload,...rest);
  };
  Object.assign(manager.panes.left,manager.createEmptyPaneState(),{
   source:{sourceId:'sftp-session:link-test',kind:'sftp',label:'Test source',capabilities:['list','read','recursive'],access:{}},
   path:'/srv',files:[{name:'site',is_dir:true,mode:16877,size:0}],
  });
  manager.setActivePane('left');
  manager.renderPane('left');
  manager.downloadFolderToBrowser('sftp-session:link-test','/srv/site','site');
 },failure);
 const queue=page.locator('#fmQueue');
 await expect(page.locator('#fmQueueSummary')).toContainText('1 failed');
 if(await page.locator('#fmQueueHeader').getAttribute('aria-expanded')!=='true') await page.locator('#fmQueueHeader').click();
 await expect(page.locator('#fmQueueList')).toBeVisible();
 return {queue};
}

test('a folder download refused for a link names the link',async({page})=>{
 const {queue}=await refusedDownload(page,{error_code:'TRANSFER_UNAVAILABLE',
  error:'Folder downloads do not include symbolic links: docs/latest',retryable:false,link_path:'docs/latest'});
 await expect(page.locator('#fmQueueList')).toContainText('Folder downloads do not include symbolic links. Remove or move "docs/latest" and try again.');
 await expect(page.locator('#fmQueueList')).not.toContainText('/srv/site/docs');
 if(shots) await queue.screenshot({path:`${shots}/folder-link-after.png`});
});

test('a failure without a link keeps the general message',async({page})=>{
 const {queue}=await refusedDownload(page,{error_code:'TRANSFER_UNAVAILABLE',error:'The transfer could not be completed.',retryable:false});
 await expect(page.locator('#fmQueueList')).toContainText('The transfer could not be completed.');
 if(shots) await queue.screenshot({path:`${shots}/folder-link-generic.png`});
});
