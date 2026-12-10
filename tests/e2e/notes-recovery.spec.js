const {test,expect}=require('playwright/test');
const {login,assertNoExternalRequests,reviewScreenshot}=require('./helpers');

for (const width of [360,1280]) test(`failed notes can retry unchanged text at ${width}px`,async({page},testInfo)=>{
    await page.setViewportSize({width,height:800});
    await login(page);
    await page.evaluate(()=>{
        const emit=socket.emit.bind(socket);
        window.__noteWrites=[];
        socket.emit=(event,data,ack)=>{
            if(event!=='save_notepad') return emit(event,data,ack);
            window.__noteWrites.push(data.text);
            if(window.__noteWrites.length===1) queueMicrotask(()=>ack({success:false}));
            else window.__finishNoteSave=()=>ack({success:true});
            return socket;
        };
        workspaceLayoutController.openContext('notes','user');
    });
    const notes=page.locator('#sessionNotepad');
    const retry=page.locator('#notepadRetryBtn');
    await notes.fill('Keep this exact note');
    await expect(page.locator('#notepadSaveStatus')).toHaveClass(/failed/);
    await expect(retry).toBeVisible();
    await expect(retry).toBeInViewport();
    const panelBox=await page.locator('#contextNotesPanel').boundingBox();
    const editorBox=await notes.boundingBox();
    expect(panelBox.y+panelBox.height-editorBox.y-editorBox.height).toBeLessThanOrEqual(24);
    if (width === 360) {
        for (const language of ['de','fr','vi','es','zh','en']) {
            await page.evaluate(value=>i18n.setLanguage(value),language);
            await expect(retry).toBeInViewport();
            expect(await retry.evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true);
            expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
        }
        expect((await retry.boundingBox()).height).toBeGreaterThanOrEqual(44);
    }
    await reviewScreenshot(page, {path:testInfo.outputPath(`notes-retry-${width}.png`),animations:'disabled'});
    await retry.click();
    await expect(retry).toBeHidden();
    expect(await page.evaluate(()=>window.__noteWrites)).toEqual(['Keep this exact note','Keep this exact note']);
    await page.evaluate(()=>window.__finishNoteSave());
    await expect(page.locator('#notepadSaveStatus')).toHaveText('Saved');
    await expect(notes).toHaveValue('Keep this exact note');
    await expect(notes).toBeFocused();
    expect(await page.evaluate(()=>notepadController.hasUnsaved())).toBe(false);
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    await assertNoExternalRequests(page);
});

const storedNote=page=>page.evaluate(()=>new Promise(resolve=>{
    socket.once('notepad_data',data=>resolve(data.notepad));
    socket.emit('get_notepad');
}));

// Two pages of one account; e2e_user keeps this notepad to itself.
async function notesPage(browser,width){
    const context=await browser.newContext({viewport:{width,height:800}});
    const page=await context.newPage();
    await login(page,'e2e_user');
    await page.evaluate(()=>workspaceLayoutController.openContext('notes','user'));
    await storedNote(page);
    return page;
}

// These tests share the notepad of e2e_user and run one after another.
test.describe('notes of one account in two pages',()=>{
    test.describe.configure({mode:'serial'});

    for (const width of [360,1280]) test(`a save from a stale page shows a conflict instead of overwriting at ${width}px`,async({browser},testInfo)=>{
        const a=await notesPage(browser,width);
        const notesA=a.locator('#sessionNotepad');
        await notesA.fill('line from A\n');
        await expect(a.locator('#notepadSaveStatus')).toHaveText('Saved');
        const b=await notesPage(browser,width);
        const notesB=b.locator('#sessionNotepad');
        await expect(notesB).toHaveValue('line from A\n');
        await notesB.fill('line from A\nline from B\n');
        await expect(b.locator('#notepadSaveStatus')).toHaveText('Saved');

        await notesA.fill('line from A\nsecond line from A\n');
        const status=a.locator('#notepadSaveStatus');
        const reload=a.locator('#notepadReloadBtn');
        await expect(status).toHaveClass(/conflict/);
        await expect(status).toHaveText('Your notes changed elsewhere. Your draft is preserved. Copy your changes or discard and reload before saving again.');
        await expect(reload).toBeVisible();
        await expect(reload).toBeInViewport();
        await expect(a.locator('#notepadRetryBtn')).toBeHidden();
        await expect(notesA).toHaveValue('line from A\nsecond line from A\n');
        expect(await a.evaluate(()=>notepadController.hasUnsaved())).toBe(true);
        expect(await storedNote(b)).toBe('line from A\nline from B\n');
        // Typing on keeps the conflict and sends nothing.
        await notesA.press('End');
        await notesA.pressSequentially('more');
        await a.waitForTimeout(600);
        await expect(status).toHaveClass(/conflict/);
        expect(await storedNote(b)).toBe('line from A\nline from B\n');
        if (width===360) {
            for (const language of ['de','fr','vi','es','zh','en']) {
                await a.evaluate(value=>i18n.setLanguage(value),language);
                await expect(reload).toBeInViewport();
                expect(await reload.evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true);
                expect(await a.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
            }
            expect((await reload.boundingBox()).height).toBeGreaterThanOrEqual(44);
        }
        await reviewScreenshot(a, {path:testInfo.outputPath(`notes-conflict-${width}.png`),animations:'disabled'});

        await reload.click();
        await expect(notesA).toHaveValue('line from A\nline from B\n');
        await expect(status).toHaveText('Saved');
        await expect(reload).toBeHidden();
        expect(await a.evaluate(()=>notepadController.hasUnsaved())).toBe(false);
        await notesA.fill('line from A\nline from B\nthird line from A\n');
        await expect(status).toHaveText('Saved');
        expect(await storedNote(b)).toBe('line from A\nline from B\nthird line from A\n');
        await assertNoExternalRequests(a);
        await a.context().close();
        await b.context().close();
    });

    // A server without the revision member (3.5.4) refuses it as an unknown
    // member; the page then saves without it for the rest of the connection.
    test('notes save without revision on a server that refuses the member',async({browser})=>{
        const context=await browser.newContext({viewport:{width:1280,height:800}});
        const page=await context.newPage();
        const saves=[];
        await page.routeWebSocket(/\/ws(\?.*)?$/,ws=>{
            const server=ws.connectToServer();
            ws.onMessage(message=>{
                const frame=JSON.parse(message);
                if (frame.t==='notes.save') {
                    saves.push(frame.p);
                    if (Object.hasOwn(frame.p,'revision')) {
                        ws.send(JSON.stringify({v:1,t:'result',id:frame.id,p:{ok:false,err:{code:'invalid_request',message:'invalid payload'}}}));
                        return;
                    }
                }
                server.send(message);
            });
        });
        await login(page,'e2e_user');
        await page.evaluate(()=>workspaceLayoutController.openContext('notes','user'));
        await storedNote(page);
        const notes=page.locator('#sessionNotepad');
        await notes.fill('kept after a rollback');
        await expect(page.locator('#notepadSaveStatus')).toHaveText('Saved');
        await notes.fill('kept after a rollback, again');
        await expect(page.locator('#notepadSaveStatus')).toHaveText('Saved');
        expect(saves).toEqual([
            {text:'kept after a rollback',revision:saves[0].revision},
            {text:'kept after a rollback'},
            {text:'kept after a rollback, again'},
        ]);
        expect(Number.isInteger(saves[0].revision)).toBe(true);
        await expect(notes).toHaveValue('kept after a rollback, again');
        expect(await storedNote(page)).toBe('kept after a rollback, again');
        await expect(page.locator('.notification-error')).toHaveCount(0);
        await assertNoExternalRequests(page);
        await context.close();
    });
});
