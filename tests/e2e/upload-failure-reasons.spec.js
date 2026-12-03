const {test,expect}=require('playwright/test');
const {login}=require('./helpers');

// A proxy in front of WebSSH that refuses the upload answers instead of
// WebSSH; the queue names the proxy, and only an administrator is told
// which settings to change.
async function uploadThroughRefusingProxy(page,username){
    await login(page,username);
    await page.route('**/api/transfers/proxy-refused/upload',route=>route.fulfill({status:413,contentType:'text/html',body:'<html><body>413 Request Entity Too Large</body></html>'}));
    await page.evaluate(()=>{
        const manager=sftpFileManager;
        manager.open();
        manager.activePane='left';
        Object.assign(manager.panes.left,{source:{sourceId:'sftp-session:proxied',kind:'sftp',capabilities:['list','write']},path:'/srv',loading:false,error:null});
        const emit=manager.socket.emit.bind(manager.socket);
        manager.socket.emit=(event,...args)=>{
            if(event==='prepare_transfer'){
                args[1]({success:true,transfer_id:'proxy-refused',url:'/api/transfers/proxy-refused/upload'});
                return manager.socket;
            }
            return emit(event,...args);
        };
        manager.renderPane('left');
        manager.updateWorkspaceActions();
    });
    const chooser=page.waitForEvent('filechooser');
    await page.locator('[data-pane-toolbar="left"] [data-pane-action="upload"]').click();
    await (await chooser).setFiles({name:'disk.img',mimeType:'application/octet-stream',buffer:Buffer.alloc(4096)});
    const queue=page.locator('#fmQueueList');
    await expect(queue).toContainText('A proxy in front of WebSSH refused the file size (HTTP 413).');
    return queue.locator('.fm-recovery-guidance p').first();
}

test('an administrator learns which proxy setting refused the upload',async({page})=>{
    const advice=await uploadThroughRefusingProxy(page,'e2e_admin');
    await expect(advice).toContainText('MAX_UPLOAD_SIZE');
    await expect(advice).toContainText('client_max_body_size');
});

test('a user is told to ask the administrator, without settings',async({page})=>{
    const advice=await uploadThroughRefusingProxy(page,'e2e_user');
    await expect(advice).toContainText('Ask your administrator');
    await expect(advice).not.toContainText('MAX_UPLOAD_SIZE');
});
