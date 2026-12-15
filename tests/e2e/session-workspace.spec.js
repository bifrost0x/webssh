const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('playwright/test');
const { login, assertNoExternalRequests, panelsAtRest, reviewScreenshot, THEMES, withoutTransitions } = require('./helpers');
const { seedLinuxSession } = require('./session-workspace-fixture');

test.use({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 4 / 3,
});

for (const [width, height] of [[844, 390], [640, 400], [320, 568]]) {
    test(`session files scroll as one area in a ${width}x${height} window`, async ({page}) => {
        await page.setViewportSize({width, height});
        await login(page);
        await seedLinuxSession(page);
        await page.locator('#contextWorkspaceLauncher').click();
        const rows = page.locator('#fmLeftList .fm-file-item');
        await expect(rows).toHaveCount(5);
        expect(await page.locator('#fmLeftList').evaluate(list => list.scrollHeight - list.clientHeight)).toBeLessThanOrEqual(1);
        await rows.last().scrollIntoViewIfNeeded();
        await expect(rows.last()).toBeInViewport({ratio: 1});
    });
}

for (const width of [390, 1920]) {
    test(`expanding session files preserves the host, folder and existing tabs at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 900});
        await login(page);
        await seedLinuxSession(page);
        if (width < 1024) await page.locator('#contextWorkspaceLauncher').click();
        await expect(page.locator('#sessionFilesPanel')).toBeVisible();
        await expect(page.locator('#fmLeftList .fm-file-item')).toHaveCount(5);
        await page.locator('#sessionDirectorySyncInput').uncheck();
        await page.evaluate(() => {
            const emit = socket.emit;
            socket.emit = function (event, payload, ...rest) {
                if (event === 'list_directory') {
                    window.__heldDirectory = payload;
                    socket.emit = emit;
                    return socket;
                }
                return emit.call(this, event, payload, ...rest);
            };
        });
        await page.locator('#fmLeftRefresh').click();
        await expect.poll(() => page.evaluate(() => Boolean(window.__heldDirectory))).toBe(true);
        await page.locator('#fmLeftPath').fill('/srv/project');
        await page.evaluate(() => {
            const request = window.__heldDirectory;
            socket.listeners('directory_listing').forEach(listener => listener({
                source_id: request.source_id, request_id: request.request_id,
                path: request.remote_path, files: sftpFileManager.panes.left.files,
            }));
        });
        await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/project');
        await page.locator('#fmLeftPath').press('Enter');
        await expect.poll(() => page.evaluate(() => sftpFileManager.panes.left.path)).toBe('/srv/project');
        await page.locator('#sessionFilesOpenManager').click();
        await expect(page.locator('#sftpFileManager')).toBeVisible();
        await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/project');
        await expect(page.locator('#fmLeftBadge')).toHaveText('ops@edge-01.example');
        await expect(page.locator('#fmLeftList .fm-file-item')).toHaveCount(5);
        await page.locator('#fmLeftPath').fill('/keep');
        await page.locator('#fmLeftPath').press('Enter');
        await expect.poll(() => page.evaluate(() => sftpFileManager.panes.left.path)).toBe('/keep');
        const returnToTerminal = async () => {
            if (width < 1024) await page.locator('#mobileAppDock').getByRole('button', {name: 'Terminal', exact: true}).click();
            else await page.locator('#workspaceNavBtn').click();
            if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextWorkspaceLauncher').click();
            await expect(page.locator('#fmLeftList .fm-file-item')).toHaveCount(5);
            await page.locator('#fmLeftPath').fill('/srv/project');
            await page.locator('#fmLeftPath').press('Enter');
            await expect.poll(() => page.evaluate(() => sftpFileManager.panes.left.path)).toBe('/srv/project');
            await page.locator('#sessionFilesOpenManager').click();
            await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/project');
        };
        await returnToTerminal();
        await expect.poll(() => page.evaluate(() => sftpFileManager.workspace.getTabs('left').map(tab => tab.paneState.path))).toEqual(['/keep', '/srv/project']);
        await expect.poll(() => page.locator('#fmLeftTabs').evaluate(container => {
            const active = container.querySelector('.active').getBoundingClientRect();
            const bounds = container.getBoundingClientRect();
            return active.left >= bounds.left - 1 && active.right <= bounds.right + 1;
        })).toBe(true);
        await returnToTerminal();
        await expect.poll(() => page.evaluate(() => sftpFileManager.workspace.getTabs('left').map(tab => tab.paneState.path))).toEqual(['/keep', '/srv/project']);
        await assertNoExternalRequests(page);
    });
}

for (const width of [390, 800, 1440]) {
    test(`command insertion reveals the terminal without executing at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 740});
        await login(page);
        await seedLinuxSession(page);
        if (width < 1024) await page.locator('#contextWorkspaceLauncher').click();
        await page.locator('#contextCommandsTab').click();
        const search = page.locator('.session-command-search');
        await search.fill('pwd');
        await page.locator('#sessionCommandsPanel').getByRole('button', {name:'Insert', exact:true}).click();
        expect(await page.evaluate(() => window.__workspaceEvents.filter(item => item.event === 'ssh_input').at(-1)?.payload)).toEqual({session_id:'workspace-linux', data:'pwd'});
        await expect(page.locator('.xterm-helper-textarea')).toBeFocused();
        if (width < 1024) {
            await expect(page.locator('#contextCommandsPanel')).toBeHidden();
            await expect(page.locator('#contextWorkspaceBackdrop')).toBeHidden();
            await page.locator('#contextWorkspaceLauncher').click();
        } else await expect(page.locator('#contextCommandsPanel')).toBeVisible();
        await expect(search).toHaveValue('pwd');
        await expect(page.locator('#sessionCommandsPanel').getByRole('button', {name:'Insert', exact:true})).toBeVisible();
        await assertNoExternalRequests(page);
    });
}

test('monitoring warnings remain readable in every theme', async ({page}) => {
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsServiceCard')).toHaveClass(/warning/);
    for (const theme of THEMES) {
        await page.evaluate(value => applyTheme(value), theme);
        for (const state of ['rest','hover','focus']) {
        if (state === 'rest') { await page.mouse.move(0,0); await page.locator('#contextDiagnosticsTab').focus(); }
        if (state === 'hover') await page.locator('#sessionDiagnosticsServiceCard').hover();
        if (state === 'focus') { await page.mouse.move(0,0); await page.locator('#sessionDiagnosticsServiceCard').focus(); }
        const ratio = await page.evaluate(() => {
            const el=document.querySelector('#sessionDiagnosticsServiceSummary');
            const ctx=document.createElement('canvas').getContext('2d',{willReadFrequently:true});
            const rgba=c=>{ctx.clearRect(0,0,1,1);ctx.fillStyle=c;ctx.fillRect(0,0,1,1);return [...ctx.getImageData(0,0,1,1).data];};
            const bg=e=>{const c=rgba(getComputedStyle(e).backgroundColor), b=e.parentElement?bg(e.parentElement):[255,255,255];return c.slice(0,3).map((v,i)=>v*c[3]/255+b[i]*(1-c[3]/255));};
            const lum=c=>c.slice(0,3).map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4).reduce((s,v,i)=>s+v*[.2126,.7152,.0722][i],0);
            const a=lum(rgba(getComputedStyle(el).color)),b=lum(bg(el));
            return (Math.max(a,b)+.05)/(Math.min(a,b)+.05);
        });
        expect.soft(ratio,`${theme} ${state}`).toBeGreaterThanOrEqual(4.5);
        }
    }
    await assertNoExternalRequests(page);
});

// The selectors whose element is not in the viewport, like toBeInViewport but
// with one observation for all of them.
const outsideViewport = (page, selectors) => page.evaluate(list => new Promise(resolve => {
    const elements = list.map(selector => document.querySelector(selector));
    const observer = new IntersectionObserver(entries => {
        observer.disconnect();
        resolve(entries.filter(entry => !(entry.intersectionRatio > 0)).map(entry => list[elements.indexOf(entry.target)]));
    });
    for (const element of elements) observer.observe(element);
}), selectors);

// The tool journey does not depend on the theme: it runs in glass, and every
// theme is checked on the way for tools and tabs that stay contained.
test('tools and tabs stay contained in every theme through the tool journey', async ({page}, testInfo) => {
    test.setTimeout(180000);
    const theme = 'glass';
    await login(page);
    await withoutTransitions(page);
    await seedLinuxSession(page);
    await page.evaluate(value => applyTheme(value), theme);
    for (const width of [360, 768, 1024, 1280, 3440]) {
        await page.setViewportSize({width, height: width === 360 ? 740 : width === 3440 ? 1440 : 768});
        await expect.poll(() => page.evaluate(() => workspaceLayoutController.getState().mode))
            .toBe(width >= 1024 ? 'desktop' : width >= 768 ? 'tablet' : 'mobile');
        if (await page.locator('#contextWorkspaceLauncher').isVisible()) {
            await page.locator('#contextWorkspaceLauncher').click();
        }
        for (const name of ['Files','Commands','Diagnostics','Notes']) {
            const panel = page.locator(`#context${name}Panel`);
            const tab = page.locator(`#context${name}Tab`);
            if (!await panel.isVisible()) await tab.click();
            await expect(panel).toBeVisible();
            await expect(tab).toHaveAttribute('aria-selected','true');
            for (const shown of [360, 1280, 3440].includes(width) ? THEMES : [theme]) {
                await page.evaluate(value => { document.body.dataset.theme = value; }, shown);
                await expect.poll(() => outsideViewport(page, ['#contextWorkspaceClose',
                    ...['Files','Commands','Diagnostics','Notes'].map(other => `#context${other}Tab`)]), `${shown} ${width} ${name}`).toEqual([]);
                expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${shown} ${width} ${name}`).toBe(true);
                if (width === 360 || width === 3440) await reviewScreenshot(page, {path:testInfo.outputPath(`${shown}-${width}-${name}.png`),animations:'disabled'});
            }
            await page.evaluate(value => { document.body.dataset.theme = value; }, theme);
        }
        await page.locator('#sessionNotepad').fill(`Retained ${theme} ${width}`);
        const views = [['hosts','manageProfilesBtn'],['commands','commandLibraryBtn'],['files','fileTransferBtn']];
        for (const [view,id] of views) {
            if (width < 768) await page.locator(`.mobile-dock-item[data-mobile-view="${view}"]`).click();
            else await page.locator(`#${id}`).click();
            await expect(page.locator('body')).toHaveAttribute('data-primary-workspace',view);
            await expect(page.locator('#contextWorkspace')).toBeHidden();
            if (width < 768) {
                // The mobile Terminal action intentionally clears the overlay.
                await page.locator('.mobile-dock-item[data-mobile-view="workspaces"]').click();
                await expect(page.locator('#contextWorkspace')).toBeHidden();
                await page.locator('#contextWorkspaceLauncher').click();
            } else await page.locator('#workspaceNavBtn').click();
            await expect(page.locator('#contextNotesPanel')).toBeVisible();
            await expect(page.locator('#sessionNotepad')).toHaveValue(`Retained ${theme} ${width}`);
        }
        await page.locator('#contextWorkspaceClose').click();
        await expect(page.locator('#contextNotesPanel')).toBeHidden();
        await expect.poll(() => page.evaluate(() => workspaceLayoutController.getState().activeContext)).toBe(null);
        await expect(page.locator('#terminal-workspace-linux .xterm-helper-textarea').first()).toBeFocused();
        expect(await page.evaluate(() => SessionManager.activeSessionId)).toBe('workspace-linux');
    }
    await assertNoExternalRequests(page);
});

test('session Files returns to its last confirmed folder after switching terminals', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    await page.locator('#sessionDirectorySyncInput').uncheck();
    await page.locator('#fmLeftPath').fill('/srv/releases');
    await page.locator('#fmLeftPath').press('Enter');
    await expect.poll(() => page.evaluate(() => ({path: sftpFileManager.panes.left.path, loading: sftpFileManager.panes.left.loading})))
        .toEqual({path: '/srv/releases', loading: false});
    await page.evaluate(() => window.__createWorkspaceSwitchSession());
    await expect.poll(() => page.evaluate(() => SessionManager.getActiveSession())).toBe('workspace-cisco');
    await page.locator('#tab-workspace-linux .tab-label').click();
    await expect.poll(() => page.evaluate(() => SessionManager.getActiveSession())).toBe('workspace-linux');
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/releases');
    await expect.poll(() => page.evaluate(() => sftpFileManager.getPaneSourceId('left'))).toBe('sftp-session:workspace-linux');
});

test('terminal selections copy through keyboard and command palette actions', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await expect(page.locator('.terminal-pane.active .xterm-helper-textarea')).toBeAttached();

    const selectTerminalOutput = () => page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const terminal = TerminalManager.terminals[terminalKey];
        terminal.selectAll();
        return terminal.getSelection();
    });
    await expect.poll(selectTerminalOutput).toContain('Production Edge');
    const keyboardSelection = await selectTerminalOutput();
    await page.locator('.terminal-pane.active .xterm-helper-textarea').focus();
    await page.keyboard.press('Control+c');
    await expect.poll(() => page.evaluate(() => window.__workspaceClipboard))
        .toBe(keyboardSelection);

    const paletteSelection = await page.evaluate(() => {
        window.__workspaceClipboard = null;
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const terminal = TerminalManager.terminals[terminalKey];
        terminal.selectAll();
        return terminal.getSelection();
    });
    expect(paletteSelection).not.toBe('');
    await page.locator('#saveTranscriptBtn').focus();
    await page.keyboard.press('Control+k');
    await page.locator('#commandPaletteInput').fill('Copy Selection');
    await page.locator('#commandPaletteInput').press('Enter');
    await expect.poll(() => page.evaluate(() => window.__workspaceClipboard))
        .toBe(paletteSelection);
    await expect(page.locator('.notification-success')).toContainText('Selection copied');
    await assertNoExternalRequests(page);
});

for (const legacyTmux of [false, true]) {
test(`tmux requires manual setup despite prompt output during attachment (${legacyTmux ? 'legacy' : 'pane mode'})`, async ({page}) => {
    await login(page);
    await seedLinuxSession(page, {
        useTmux: true, directorySync: true, legacyTmux,
        // Captured startup sequence from tmux 3.4: paste mode is enabled
        // before device-attribute and foreground/background colour queries.
        initialLiveOutput: '\x1b[?1049h\x1b[?2004h\x1b[c\x1b[>c\x1b[>q'
            + '\x1b]10;?\x1b\\\x1b]11;?\x1b\\ops@edge:~$ ',
    });
    // Exercise initial buffering and its write callback, without injecting a
    // second prompt after attachment to repair readiness for the test.
    await expect.poll(() => page.evaluate(() => {
        const key = TerminalManager.sessionTerminals['workspace-linux'][0];
        return TerminalManager.terminals[key].buffer.active.getLine(0)?.translateToString(true);
    })).toContain('ops@edge:~$');
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    await expect(page.locator('#sessionDirectorySyncInput')).toBeChecked();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current');
    await page.locator('#fmLeftList .fm-file-item').filter({hasText: 'releases'}).dblclick();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current/releases');
    await expect(page.locator('#sessionDirectorySyncStatus')).toContainText('not set up');
    await page.locator('#sessionDirectorySyncSetup summary').click();
    await page.locator('#sessionDirectorySyncCopy').click();
    await expect(page.locator('#sessionDirectorySyncCommand')).toBeVisible();
    expect(await page.evaluate(()=>window.__workspaceClipboard)).toBe(
        fs.readFileSync(path.join(__dirname,'../../static/shell/tmux-sync.bash'),'utf8'));
    const sent = await page.evaluate(() => window.__workspaceEvents.filter(event => event.event === 'ssh_input'));
    expect(sent.filter(event=>event.payload.data.startsWith('cd -- '))).toEqual([]);
    expect(sent.some(event=>event.payload.data.includes('__webssh_sync_v1'))).toBe(false);
    await page.locator('#sessionDirectorySyncInput').uncheck();
    await expect(page.locator('#sessionDirectorySyncHelp')).toBeHidden();
    await assertNoExternalRequests(page);
});

test(`tmux folder double-clicks synchronize repeatedly (${legacyTmux ? 'legacy' : 'pane mode'})`, async ({page}) => {
    await login(page);
    await seedLinuxSession(page, {useTmux: true, directorySync: true, legacyTmux});
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current');
    await page.evaluate(() => new Promise(resolve => {
        const key = TerminalManager.sessionTerminals['workspace-linux'][0];
        // Captured tmux behavior: alternate outer screen, one prompt enable;
        // short subsequent commands do not produce another DEC 2004 transition.
        TerminalManager.terminals[key].write('\x1b[?1049h\x1b[?2004hops@edge:~$ ', resolve);
    }));
    await page.evaluate(() => {window.__workspaceDirectory.prompt={generation:1,phase:'p'};});
    await expect(page.locator('#sessionDirectorySyncStatus')).toContainText('paused');
    await page.evaluate(async () => {
        await SSHInput.send('workspace-linux','\r');
        window.__workspaceDirectory.prompt.generation=2;
        const key=TerminalManager.sessionTerminals['workspace-linux'][0];
        await new Promise(resolve=>TerminalManager.terminals[key].write('\r\nops@edge$ ',resolve));
    });
    await expect(page.locator('#sessionDirectorySyncStatus')).toContainText('ready');
    await expect(page.locator('#sessionDirectorySyncInput')).toBeChecked();
    for (const viewport of [{width: 1920, height: 1080}, {width: 1280, height: 800}]) {
        await page.setViewportSize(viewport);
        const help = await page.locator('#sessionDirectorySyncHelp').boundingBox();
        const panel = await page.locator('#sessionFilesPanel').boundingBox();
        const list = await page.locator('#fmLeftList').boundingBox();
        expect(help.height).toBeLessThan(70);
        expect(list.height).toBeGreaterThan(panel.height * 0.5);
    }
    const folder = page.locator('#fmLeftList .fm-file-item').filter({hasText: 'releases'});
    await folder.dblclick();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current/releases');
    await folder.dblclick();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current/releases/releases');
    const sent = await page.evaluate(() => window.__workspaceEvents.filter(event => event.event === 'ssh_input'));
    expect(sent.filter(event=>event.payload.data.startsWith('cd -- ')).map(event => event.payload)).toEqual([
        {session_id: 'workspace-linux', data: "cd -- '/srv/webssh/current/releases'\r"},
        {session_id: 'workspace-linux', data: "cd -- '/srv/webssh/current/releases/releases'\r"},
    ]);
    await page.evaluate(() => window.SessionDirectorySync.noteInput('workspace-linux', 'unfinished'));
    await folder.dblclick();
    await expect(page.locator('.notification').filter({hasText: 'Folder sync paused'})).toBeVisible();
    expect(await page.evaluate(() => window.__workspaceEvents.filter(event => event.event === 'ssh_input' && event.payload.data.startsWith('cd -- ')).length)).toBe(2);
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current/releases/releases/releases');
    await assertNoExternalRequests(page);
});
}

for (const legacy of [false, true]) {
test(`tmux folder clicks preserve continuation input (${legacy ? 'legacy' : 'pane mode'})`, async ({page}) => {
    await login(page);
    await seedLinuxSession(page, {useTmux: true, directorySync: true});
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current');
    await page.evaluate(({legacy}) => new Promise(resolve => {
        if (legacy) delete window.__workspaceDirectory.bracketed_paste;
        const key = TerminalManager.sessionTerminals['workspace-linux'][0];
        TerminalManager.terminals[key].write('\x1b[?1049h\x1b[?2004hops@edge:~$ ', resolve);
    }), {legacy});
    await page.evaluate(async () => {
        const key = TerminalManager.sessionTerminals['workspace-linux'][0];
        await SSHInput.send('workspace-linux', 'cat <<EOF');
        await SSHInput.send('workspace-linux', '\r');
        await new Promise(resolve => TerminalManager.terminals[key].write('cat <<EOF\r\n> ', resolve));
    });
    const folder = page.locator('#fmLeftList .fm-file-item').filter({hasText: 'releases'});
    await folder.dblclick();
    await expect(page.locator('.notification').filter({hasText: 'Folder sync paused'})).toBeVisible();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current/releases');
    expect(await page.evaluate(() => window.__workspaceEvents.filter(event =>
        event.event === 'ssh_input' && event.payload.data.startsWith('cd -- ')).length)).toBe(0);
    await assertNoExternalRequests(page);
});
}

test('Android IME composition sends the complete value without its stale prefix', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const terminal = TerminalManager.terminals[terminalKey];
        const textarea = terminal.textarea;
        window.__androidCompositionDispose = TerminalManager.setupAndroidCompositionGuard(
            terminal,
            true,
        );

        textarea.value = '1';
        textarea.setSelectionRange(1, 1);
        textarea.dispatchEvent(new CompositionEvent('compositionstart', {
            bubbles: true,
        }));
        textarea.value = '12345';
        textarea.setSelectionRange(5, 5);
        textarea.dispatchEvent(new CompositionEvent('compositionupdate', {
            bubbles: true,
            data: '12345',
        }));
        textarea.dispatchEvent(new CompositionEvent('compositionend', {
            bubbles: true,
            data: '12345',
        }));
    });

    await expect.poll(() => page.evaluate(() => window.__workspaceEvents
        .filter(event => event.event === 'ssh_input')
        .map(event => event.payload.data))).toContain('12345');
    expect(await page.evaluate(() => window.__workspaceEvents
        .filter(event => event.event === 'ssh_input')
        .map(event => event.payload.data))).not.toContain('2345');
    await page.evaluate(() => window.__androidCompositionDispose());
    await assertNoExternalRequests(page);
});

test('Android IME input-before-keydown rollover is forwarded exactly once', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const terminal = TerminalManager.terminals[terminalKey];
        const textarea = terminal.textarea;
        window.__androidCompositionDispose = TerminalManager.setupAndroidCompositionGuard(
            terminal,
            true,
        );

        for (const character of '12345') {
            textarea.value += character;
            textarea.setSelectionRange(textarea.value.length, textarea.value.length);
            textarea.dispatchEvent(new InputEvent('input', {
                bubbles: true,
                composed: true,
                data: character,
                inputType: 'insertText',
            }));
            const keydown = new KeyboardEvent('keydown', {
                bubbles: true,
                cancelable: true,
                key: 'Unidentified',
            });
            Object.defineProperty(keydown, 'keyCode', {value: 229});
            textarea.dispatchEvent(keydown);
            const keyup = new KeyboardEvent('keyup', {
                bubbles: true,
                key: character,
            });
            Object.defineProperty(keyup, 'keyCode', {
                value: character.charCodeAt(0),
            });
            textarea.dispatchEvent(keyup);
        }
    });

    await expect.poll(() => page.evaluate(() => window.__workspaceEvents
        .filter(event => event.event === 'ssh_input')
        .map(event => event.payload.data)
        .join(''))).toBe('12345');
    await page.waitForTimeout(50);
    expect(await page.evaluate(() => window.__workspaceEvents
        .filter(event => event.event === 'ssh_input')
        .map(event => event.payload.data)
        .join(''))).toBe('12345');
    await page.evaluate(() => window.__androidCompositionDispose());
    await assertNoExternalRequests(page);
});

test('tmux resync ignores replayed OSC 52 and accepts a live clipboard selection', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page, {
        useTmux: true,
    });
    await expect.poll(() => page.evaluate(() => (
        TerminalManager.getTranscript('workspace-linux')
    ))).toContain('Production Edge');

    const tabCount = await page.locator('.session-tab').count();
    await page.evaluate(() => {
        window.__workspaceClipboard = null;
        SessionManager.restoreSession({
            session_id: 'workspace-linux',
            buffered_output: [
                '\u001b]52;;c3RhbGUgdG11eCBzZWxlY3Rpb24=\u0007',
                'resynced tmux session',
                'ops@edge-01:~$ ',
            ].join('\r\n'),
            output_sequence: 2,
        });
    });

    await expect.poll(() => page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const buffer = TerminalManager.terminals[terminalKey].buffer.active;
        return Array.from({length: buffer.length}, (_unused, index) => (
            buffer.getLine(index)?.translateToString(true) || ''
        )).join('\n');
    })).toContain('resynced tmux session');
    await expect(page.locator('.session-tab')).toHaveCount(tabCount);

    await page.waitForTimeout(100);
    expect(await page.evaluate(() => window.__workspaceClipboard)).toBeNull();

    await page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        TerminalManager.terminals[terminalKey].write(
            '\u001b]52;;dG11eCBzZWxlY3Rpb24=\u0007',
        );
    });

    expect(await page.evaluate(() => window.__workspaceClipboard)).toBeNull();
    await page.locator('#notificationContainer .notification-action').click();
    await expect.poll(() => page.evaluate(() => window.__workspaceClipboard))
        .toBe('tmux selection');
    await assertNoExternalRequests(page);
});

test('clipboard fallback preserves terminal focus and subsequent input', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {configurable: true, value: undefined});
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const terminal = TerminalManager.terminals[terminalKey];
        terminal.focus();
        terminal.selectAll();
        window.__workspaceEvents = [];
        window.__fallbackCopyCalls = 0;
        document.execCommand = command => {
            if (command === 'copy') window.__fallbackCopyCalls += 1;
            return command === 'copy';
        };
    });

    await page.keyboard.press(process.platform === 'darwin' ? 'Meta+c' : 'Control+c');
    expect(await page.evaluate(() => window.__fallbackCopyCalls)).toBe(1);
    await expect(page.locator('.terminal-pane.active .xterm-helper-textarea')).toBeFocused();
    await page.keyboard.type('ls');
    await expect.poll(() => page.evaluate(() => window.__workspaceEvents
        .filter(event => event.event === 'ssh_input')
        .map(event => event.payload.data)
        .join(''))).toBe('ls');
    await assertNoExternalRequests(page);
});

test('plain SSH sessions ignore remote OSC 52 clipboard writes', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);

    await page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        TerminalManager.terminals[terminalKey].write(
            '\u001b]52;;dW50cnVzdGVkIHJlbW90ZSBvdXRwdXQ=\u0007',
        );
    });
    await page.waitForTimeout(100);

    expect(await page.evaluate(() => window.__workspaceClipboard)).toBeNull();
    await assertNoExternalRequests(page);
});

test('terminal refits and resynchronizes the PTY after a transient narrow layout', async ({ page }) => {
    await page.setViewportSize({width: 1440, height: 900});
    await login(page);
    await seedLinuxSession(page, {useTmux: true, initialLiveOutput: '\r\n'});
    await expect.poll(() => page.evaluate(() => TerminalManager.terminalReady['workspace-linux'])).toBe(true);
    await panelsAtRest(page);
    await expect.poll(() => page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        const size = TerminalManager.syncedSizes['workspace-linux'];
        return TerminalManager.fitSyncTimer === null && TerminalManager.layoutSyncTimer === null
            && term.cols > 40 && size?.cols === term.cols && size?.rows === term.rows;
    })).toBe(true);
    const fullSize = await page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        return {cols: term.cols, rows: term.rows};
    });

    // Background tabs and minimized windows can report a transient tiny layout.
    // The layout then recovers without a further window resize event.
    await page.evaluate(() => {
        const wrapper = TerminalManager.terminals['workspace-linux'].element.closest('.terminal-wrapper');
        wrapper.style.setProperty('width', '95px', 'important');
        wrapper.style.setProperty('max-width', '95px', 'important');
        window.dispatchEvent(new Event('resize'));
    });
    await expect.poll(() => page.evaluate(() => {
        const resize = window.__workspaceEvents.filter(e => e.event === 'ssh_resize').at(-1)?.payload;
        return TerminalManager.terminals['workspace-linux'].cols < 20 && resize?.cols < 20;
    })).toBe(true);
    // Let every delayed resize handler finish before the layout recovers.
    await page.waitForTimeout(400);
    await page.evaluate(() => {
        const wrapper = TerminalManager.terminals['workspace-linux'].element.closest('.terminal-wrapper');
        wrapper.style.removeProperty('width');
        wrapper.style.removeProperty('max-width');
    });

    await expect.poll(() => page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        const resize = window.__workspaceEvents.filter(e => e.event === 'ssh_resize').at(-1)?.payload;
        return {
            local: {cols: term.cols, rows: term.rows},
            remote: resize ? {cols: resize.cols, rows: resize.rows} : null,
        };
    })).toEqual({local: fullSize, remote: fullSize});
});

test('hidden page layouts keep the terminal size and never report a shrunk PTY size', async ({ page }) => {
    await page.setViewportSize({width: 1440, height: 900});
    await login(page);
    await seedLinuxSession(page, {useTmux: true, initialLiveOutput: '\r\n'});
    await expect.poll(() => page.evaluate(() => TerminalManager.terminalReady['workspace-linux'])).toBe(true);
    await panelsAtRest(page);
    await expect.poll(() => page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        const size = TerminalManager.syncedSizes['workspace-linux'];
        return TerminalManager.fitSyncTimer === null && TerminalManager.layoutSyncTimer === null
            && term.cols > 40 && size?.cols === term.cols && size?.rows === term.rows;
    })).toBe(true);
    const fullSize = await page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        window.__workspaceEvents = [];
        Object.defineProperty(document, 'hidden', {configurable: true, get: () => true});
        const wrapper = term.element.closest('.terminal-wrapper');
        wrapper.style.setProperty('width', '95px', 'important');
        wrapper.style.setProperty('max-width', '95px', 'important');
        window.dispatchEvent(new Event('resize'));
        return {cols: term.cols, rows: term.rows};
    });
    // Let every resize path (layout controller, observer, window handler) run.
    await page.waitForTimeout(600);
    expect(await page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        return {cols: term.cols, rows: term.rows};
    })).toEqual(fullSize);
    const reportedSizes = () => page.evaluate(() => window.__workspaceEvents
        .filter(e => e.event === 'ssh_resize')
        .map(e => ({cols: e.payload.cols, rows: e.payload.rows})));
    // Forced pane syncs may repeat the current size; a shrunk size must never reach the PTY.
    for (const size of await reportedSizes()) expect(size).toEqual(fullSize);

    await page.evaluate(() => {
        const wrapper = TerminalManager.terminals['workspace-linux'].element.closest('.terminal-wrapper');
        wrapper.style.removeProperty('width');
        wrapper.style.removeProperty('max-width');
        delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
    });
    await page.waitForTimeout(400);
    expect(await page.evaluate(() => {
        const term = TerminalManager.terminals['workspace-linux'];
        return {cols: term.cols, rows: term.rows};
    })).toEqual(fullSize);
    for (const size of await reportedSizes()) expect(size).toEqual(fullSize);
});
