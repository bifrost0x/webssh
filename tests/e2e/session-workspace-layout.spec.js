const fs = require('node:fs');
const { test, expect } = require('playwright/test');
const { openWorkspace, login, assertNoExternalRequests, panelsAtRest, reviewScreenshot } = require('./helpers');
const { applyCaptureTheme } = require('./capture-output');
const { captureAssetsEnabled, capturePath, pngSize, seedLinuxSession } = require('./session-workspace-fixture');

test.use({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 4 / 3,
});

test.describe('Werkbank reference capture', () => {
    test.use({viewport:{width:1600,height:900},deviceScaleFactor:1});
    test('reference workspace keeps the terminal budget with compact tools',async({page},testInfo)=>{
        await login(page);
        await seedLinuxSession(page);
        await expect(page.locator('#sessionFilesPanel')).toBeVisible();
        await expect.poll(()=>page.evaluate(()=>TerminalManager.getTranscript('workspace-linux'))).toContain('Production Edge');
        await page.evaluate(async()=>{
            await document.fonts.ready;
            const key=TerminalManager.sessionTerminals['workspace-linux'][0];
            await new Promise(resolve=>TerminalManager.terminals[key].write('',resolve));
            await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
        });
        await expect(page.locator('#contextWorkspaceTabs')).toHaveCSS('flex-direction','column');
        const dimensions=await page.evaluate(()=>{
            const key=TerminalManager.sessionTerminals['workspace-linux'][0];
            const term=TerminalManager.terminals[key];
            return {cols:term.cols,rows:term.rows,font:term.options.fontSize,viewport:[innerWidth,innerHeight],dpr:devicePixelRatio};
        });
        expect(dimensions.font).toBe(16);
        expect(dimensions.cols).toBeGreaterThan(100);
        expect(dimensions.rows).toBeGreaterThan(30);
        await reviewScreenshot(page, {path:testInfo.outputPath('workspace-reference.png'),animations:'disabled'});
        fs.writeFileSync(testInfo.outputPath('terminal-budget.json'),JSON.stringify(dimensions,null,2));
        await assertNoExternalRequests(page);
    });
});

test('compact desktop retains terminal geometry and every context tool', async ({page}, testInfo) => {
    await page.setViewportSize({width:1280, height:720});
    await login(page);
    await page.evaluate(() => document.fonts.ready);
    await seedLinuxSession(page);
    const terminal = () => page.evaluate(() => {
        const key = TerminalManager.sessionTerminals['workspace-linux'][0];
        const term = TerminalManager.terminals[key];
        return {cols:term.cols, rows:term.rows, font:term.options.fontSize};
    });
    const before = await terminal();
    for (const [tab, panel] of [['contextNotesTab','contextNotesPanel'],['contextCommandsTab','contextCommandsPanel'],['contextDiagnosticsTab','contextDiagnosticsPanel'],['contextFilesTab','contextFilesPanel']]) {
        if (!await page.locator(`#${panel}`).isVisible()) await page.locator(`#${tab}`).click();
        await expect(page.locator(`#${panel}`)).toBeVisible();
        await expect(page.locator('#contextWorkspaceClose')).toBeInViewport();
        await expect.poll(terminal).toEqual(before);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        await reviewScreenshot(page, {path:testInfo.outputPath(`tool-${tab}.png`), animations:'disabled'});
    }
    await reviewScreenshot(page, {path:testInfo.outputPath('workspace-1280.png'), animations:'disabled'});
    await page.locator('#fileTransferBtn').click();
    await expect(page.locator('#sftpFileManager')).toBeVisible();
    await reviewScreenshot(page, {path:testInfo.outputPath('files-1280.png'), animations:'disabled'});
    await assertNoExternalRequests(page);
});

test('session helpers name the host once and route management to the matching command section', async ({page}) => {
    await page.setViewportSize({width: 1280, height: 720});
    await login(page);
    await seedLinuxSession(page);
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    await expect(page.locator('#sessionFilesHeading')).toHaveText('Production Edge');
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current');
    await expect(page.locator('#workspaceFilesBtn')).toHaveCount(0);
    await page.locator('#contextCommandsTab').click();
    await expect(page.locator('#sessionCommandsMount .command-kind-badge')).toHaveCount(0);
    await page.getByRole('button', {name: 'Manage Commands', exact: true}).click();
    await expect(page.locator('#commandLibraryPanel')).toBeVisible();
});

test('single-session workspace keeps terminal primary with on-demand Files, Diagnostics, and Notes', async ({ page }, testInfo) => {
    // A long journey: about 15 seconds on a fast machine, more on a busy runner.
    test.setTimeout(60000);
    await login(page);
    await seedLinuxSession(page);

    await expect(page.locator('#toggleHostRail')).toBeVisible();
    await expect(page.locator('#toggleHostRail')).toHaveAttribute('aria-expanded', 'false');
    await page.locator('#workspaceFavoritesBtn').click();
    await expect(page.locator('body')).toHaveAttribute('data-host-access-filter', 'favorites');
    await expect(page.locator('#shellHostAccess')).toBeVisible();
    await page.locator('#toggleHostRail').click();
    await expect(page.locator('body')).toHaveAttribute('data-host-access-filter', '');
    await page.locator('#toggleHostRail').click();
    await expect(page.locator('#toggleHostRail')).toHaveAttribute('aria-expanded', 'false');
    await page.locator('#shellSearchBtn').click();
    await expect(page.locator('#commandPaletteModal')).toBeVisible();
    await page.locator('#commandPaletteInput').press('Escape');
    await expect(page.locator('#commandPaletteModal')).toBeHidden();

    const filesTab = page.locator('#contextFilesTab');
    await expect(filesTab).toBeEnabled();
    await expect(filesTab).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#contextWorkspace')).toBeVisible();
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await expect(page.locator('#fmLeftBadge')).toHaveText('ops@edge-01.example');
    await expect(page.locator('#fmLeftList .fm-file-item')).toHaveCount(5);
    await expect(page.locator('#fmRightPane')).toBeHidden();
    await expect(page.locator('#fmTransfer')).toBeHidden();
    await expect(page.locator('#fmEmbeddedUpload')).toBeVisible();
    await expect(page.locator('#fmNewFolder')).toBeEnabled();
    await expect(page.locator('#fmEmbeddedUpload')).toBeEnabled();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current');
    await page.locator('.fm-embedded-mode > .fm-toolbar .fm-action-menu-new > summary').click();
    await expect(page.locator('#fmNewFile')).toBeVisible();
    await expect(page.locator('#fmNewFolder')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('#fmNewFolder')).toBeHidden();
    await page.evaluate(() => document.fonts.ready);
    await page.setViewportSize({width: 1586, height: 991});
    await page.locator('.terminal-pane.active .xterm-helper-textarea').focus();
    await expect.poll(() => page.evaluate(() => TerminalManager.terminals['workspace-linux']?.cols || 0)).toBeGreaterThanOrEqual(80);
    const referenceTerminal = await page.evaluate(() => { const term = TerminalManager.terminals['workspace-linux']; return {cols: term.cols, rows: term.rows, fontSize: term.options.fontSize}; });
    await reviewScreenshot(page, {path: test.info().outputPath('workspace-reference-render.png'), scale: 'css'});
    await page.setViewportSize({width: 1280, height: 720});
    await panelsAtRest(page);
    const overlayTerminalWidth = await page.locator('#terminalGrid').evaluate(element => element.getBoundingClientRect().width);
    await filesTab.click();
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    await expect.poll(() => page.locator('#terminalGrid').evaluate(element => element.getBoundingClientRect().width)).toBe(overlayTerminalWidth);
    await filesTab.click();
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(1);
    await expect.poll(() => page.evaluate(() => TerminalManager.terminals['workspace-linux']?.cols || 0)).toBeGreaterThanOrEqual(80);
    const laptopTerminal = await page.evaluate(() => { const term = TerminalManager.terminals['workspace-linux']; return {cols: term.cols, rows: term.rows, fontSize: term.options.fontSize}; });
    await testInfo.attach('terminal-geometry', {body: JSON.stringify({reference1586: referenceTerminal, laptop1280: laptopTerminal}, null, 2), contentType: 'application/json'});
    console.log('Terminal geometry:', JSON.stringify({reference1586: referenceTerminal, laptop1280: laptopTerminal}));
    await reviewScreenshot(page, {path: test.info().outputPath('workspace-1280-render.png'), scale: 'css'});
    await page.setViewportSize({width: 1920, height: 1080});

    await page.locator('#sessionFilesOpenManager').click();
    await expect(page.locator('#sftpFileManager')).toBeVisible();
    await page.locator('#fmLayoutSplit').click();
    await page.evaluate(async () => {
        const manager = window.sftpFileManager;
        const source = manager.sourceDescriptorForSession(SessionManager.getSession('workspace-linux'));
        await manager.openWorkspaceSource('left', source);
        await manager.openWorkspaceSource('right', source);
    });
    await expect(page.locator('#fmRightList .fm-file-item')).toHaveCount(5);
    await page.locator('#fmLeftList .fm-file-item').filter({hasText: 'compose.yaml'}).click();
    await expect(page.locator('#fmLeftPane [data-pane-action="preview"]')).toBeEnabled();
    await page.setViewportSize({width: 1586, height: 991});
    await reviewScreenshot(page, {path: test.info().outputPath('files-reference-render.png'), scale: 'css'});
    await page.setViewportSize({width: 1920, height: 1080});
    await page.locator('#workspaceNavBtn').click();
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await expect(page.locator('#fmNewFolder')).toBeEnabled();
    await expect(page.locator('#fmEmbeddedUpload')).toBeEnabled();

    const embeddedFileLayout = await page.evaluate(() => {
        const bounds = element => element.getBoundingClientRect();
        const toolbar = document.querySelector('.fm-embedded-mode .fm-toolbar');
        const toolbarBounds = bounds(toolbar);
        const toolbarButtons = Array.from(toolbar.querySelectorAll('.fm-toolbar-left > .fm-action-menu > summary, .fm-toolbar-right > button, .fm-toolbar-right > .fm-action-menu > summary'))
            .filter(button => bounds(button).width > 0 && bounds(button).height > 0);
        const fileRows = Array.from(document.querySelectorAll(
            '.fm-embedded-mode #fmLeftList .fm-file-item',
        ));
        const xterm = document.querySelector('.terminal-pane.active .xterm');
        const viewport = document.querySelector('.terminal-pane.active .xterm-viewport');
        const themeProbe = document.createElement('span');
        themeProbe.style.backgroundColor = 'color-mix(in srgb, var(--term-background) 100%, transparent)';
        document.body.appendChild(themeProbe);
        const terminalBackground = getComputedStyle(themeProbe).backgroundColor;
        themeProbe.remove();
        return {
            maxRowHeight: Math.max(...fileRows.map(row => bounds(row).height)),
            toolbarOverflow: toolbar.scrollWidth - toolbar.clientWidth,
            toolbarRows: new Set(toolbarButtons
                .map(button => Math.round(bounds(button).top))).size,
            toolbarButtonsInside: toolbarButtons.every(button => {
                const buttonBounds = bounds(button);
                return buttonBounds.left >= toolbarBounds.left
                    && buttonBounds.right <= toolbarBounds.right + 1;
            }),
            xtermPadding: getComputedStyle(xterm).padding,
            viewportBackground: getComputedStyle(viewport).backgroundColor,
            paneBackground: getComputedStyle(xterm.closest('.terminal-pane')).backgroundColor,
            terminalBackground,
        };
    });
    expect(embeddedFileLayout.maxRowHeight).toBeLessThanOrEqual(46);
    expect(embeddedFileLayout.toolbarOverflow).toBeLessThanOrEqual(1);
    expect(embeddedFileLayout.toolbarRows).toBe(1);
    expect(embeddedFileLayout.toolbarButtonsInside).toBe(true);
    expect(embeddedFileLayout.xtermPadding).toBe('0px');
    expect(embeddedFileLayout.viewportBackground).toBe('rgba(0, 0, 0, 0)');
    expect(embeddedFileLayout.paneBackground).toBe(embeddedFileLayout.terminalBackground);

    const directorySync = page.locator('#sessionDirectorySyncInput');
    await expect(directorySync).toBeChecked();
    await directorySync.uncheck();
    await page.locator('#fmLeftList .fm-file-item[data-index="0"]').dblclick();
    await expect(page.locator('#fmLeftPath')).toHaveValue('/srv/webssh/current/releases');
    expect(await page.evaluate(() => window.__workspaceInsightSample || 0)).toBe(0);
    await expect(page.locator('#notepadPanel')).toBeHidden();

    const geometry = await page.evaluate(() => {
        const box = selector => {
            const rect = document.querySelector(selector).getBoundingClientRect();
            return { left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom, width: rect.width };
        };
        return {
            terminal: box('#terminalGrid'),
            files: box('#sessionFilesPanel'),
            workspace: box('#workspace'),
            context: box('#contextWorkspace'),
            panels: box('.context-workspace-panels'),
            tablist: box('#contextWorkspaceTabs'),
            viewport: { width: innerWidth, height: innerHeight },
        };
    });
    expect(geometry.terminal.width).toBeGreaterThan(650);
    expect(geometry.files.width).toBeGreaterThanOrEqual(320);
    expect(geometry.terminal.right).toBeLessThanOrEqual(geometry.files.left + 1);
    expect(geometry.files.right).toBeLessThanOrEqual(geometry.viewport.width);
    expect(geometry.context.right).toBeLessThanOrEqual(geometry.viewport.width);
    expect(geometry.tablist.right).toBeLessThanOrEqual(geometry.viewport.width);
    expect(geometry.files.bottom).toBeLessThanOrEqual(geometry.viewport.height);

    const initialContextWidth = await page.locator('#contextWorkspace').evaluate(
        element => element.getBoundingClientRect().width,
    );
    await page.locator('#contextWorkspaceResizer').focus();
    await page.locator('#contextWorkspaceResizer').press('ArrowLeft');
    await expect.poll(() => page.evaluate(() => Number(
        localStorage.getItem('webssh.workspace.contextWidth'),
    ))).toBe(Math.round(initialContextWidth - 76 + 24));
    await expect.poll(() => page.locator('#contextWorkspace').evaluate(
        element => element.getBoundingClientRect().width,
    )).toBe(initialContextWidth + 24);

    if (captureAssetsEnabled()) {
        await applyCaptureTheme(page);
        const screenshotPath = capturePath('session-workspace.png');
        await reviewScreenshot(page, {
            path: screenshotPath,
            animations: 'disabled',
            caret: 'hide',
        });
        expect(pngSize(screenshotPath)).toEqual({ width: 2560, height: 1440 });
    }

    const commandsTab = page.locator('#contextCommandsTab');
    await expect(commandsTab).toBeEnabled();
    await commandsTab.click();
    await expect(page.locator('#sessionCommandsPanel')).toBeVisible();
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    await expect(page.locator('.session-command-search')).toBeFocused();
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
    await expect(page.locator('.session-command-item')).not.toHaveCount(0);
    if (captureAssetsEnabled()) {
        const commandsScreenshotPath = capturePath('session-commands-context.png');
        await reviewScreenshot(page, {
            path: commandsScreenshotPath,
            animations: 'disabled',
            caret: 'hide',
        });
        expect(pngSize(commandsScreenshotPath)).toEqual({ width: 2560, height: 1440 });
    }
    const insertedCommand = await page.locator('.session-command-item code').first().innerText();
    await page.locator('.session-command-item').first().getByRole('button', { name: 'Insert' }).click();
    await expect(page.locator('#sessionCommandsPanel')).toBeVisible();
    const insertedEvent = await page.evaluate(() => window.__workspaceEvents
        .filter(event => event.event === 'ssh_input')
        .at(-1));
    expect(insertedEvent.payload).toEqual({
        session_id: 'workspace-linux',
        data: insertedCommand,
    });
    expect(insertedCommand).not.toMatch(/[\r\n]/);

    await page.getByRole('button', { name: 'Manage Commands' }).click();
    await expect(page.locator('#commandWorkspaceModal')).toHaveClass(/show/);
    await expect(page.locator('#sessionCommandsPanel')).toBeHidden();
    await page.locator('#workspaceNavBtn').click();
    await expect(page.locator('#sessionCommandsPanel')).toBeVisible();

    await page.locator('#contextNotesTab').click();
    await expect(page.locator('#notepadPanel')).toBeVisible();
    await expect(page.locator('#sessionNotepad')).toHaveValue(/Release checklist/);
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    expect(await page.evaluate(() => window.__workspaceInsightSample || 0)).toBe(0);
    await page.locator('#contextWorkspaceClose').click();
    await expect(page.locator('#notepadPanel')).toBeHidden();
    await expect(page.locator('#contextWorkspace')).toBeVisible();
    await expect.poll(() => page.locator('#contextWorkspace').evaluate(element => element.getBoundingClientRect().width)).toBe(76);
    await page.evaluate(() => {
        window.sessionWorkspace.setVisible(false);
        window.sessionWorkspace.setVisible(true);
    });
    await expect(page.locator('#contextWorkspace')).toBeVisible();
    await expect.poll(() => page.locator('#contextWorkspace').evaluate(element => element.getBoundingClientRect().width)).toBe(76);
    await expect(page.locator('#contextWorkspaceLauncher')).toBeHidden();
    await page.locator('#contextNotesTab').click();
    await expect(page.locator('#notepadPanel')).toBeVisible();

    const diagnosticsTab = page.locator('#contextDiagnosticsTab');
    await expect(diagnosticsTab).toBeEnabled();
    await diagnosticsTab.click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsState')).toHaveText('Live');
    await expect(page.locator('#sessionDiagnosticsMemoryValue')).toHaveText('62.5%');
    await expect(page.locator('#sessionDiagnosticsDiskValue')).toHaveText('61.0%');
    await expect(page.locator('#sessionDiagnosticsOs')).toHaveText('Ubuntu 24.04.2 LTS');
    await expect(page.locator('#sessionDiagnosticsCpuValue')).toContainText('%', { timeout: 6000 });
    await page.locator('#contextWorkspaceClose').click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeHidden();

    await page.evaluate(() => SessionManager.setSplitLayout(2));
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    await expect(filesTab).toBeEnabled();
    await filesTab.click();
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await page.locator('#contextWorkspaceClose').click();
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    await page.evaluate(() => SessionManager.setSplitLayout(1));
    await expect(filesTab).toBeEnabled();
    await expect(filesTab).toHaveAttribute('aria-selected', 'false');
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    await assertNoExternalRequests(page);
});

test('embedded Workspace SFTP keeps folder drag beside the Move picker', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);

    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await expect(page.locator('#fmTransferBetween')).toBeHidden();

    const source = page.locator('#fmLeftList .fm-file-item[data-index="1"]');
    const target = page.locator('#fmLeftList .fm-file-item[data-index="0"]');
    const move = page.locator('#fmMove');
    await page.locator('.fm-embedded-mode > .fm-toolbar .fm-action-menu-more > summary').click();
    await expect(move).toBeVisible();
    await expect(move).toBeDisabled();
    await page.keyboard.press('Escape');
    await source.click();
    await page.locator('.fm-embedded-mode > .fm-toolbar .fm-action-menu-more > summary').click();
    await expect(move).toBeEnabled();

    await move.click();
    await expect(page.locator('.fm-move-picker')).toBeVisible();
    await expect(page.locator('[data-move-picker-path]')).toHaveText(
        '/srv/webssh/current',
    );
    await expect(page.locator('[data-move-picker-confirm]')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(page.locator('.fm-move-picker')).toHaveCount(0);

    await source.dragTo(target);

    await expect.poll(() => page.evaluate(() => (
        window.__workspaceEvents.find(event => event.event === 'rename_file')?.payload
    ))).toMatchObject({
        source_id: 'sftp-session:workspace-linux',
        old_path: '/srv/webssh/current/compose.yaml',
        new_path: '/srv/webssh/current/releases/compose.yaml',
    });
    await expect(page.locator('.fm-directory-drop-target')).toHaveCount(0);
    await assertNoExternalRequests(page);
});

test('360px mobile workspace keeps tools available and preserves context across live resizes', async ({ page, browserName }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await login(page);
    await seedLinuxSession(page);
    await page.waitForTimeout(500);

    expect(await page.evaluate(() => window.__workspaceInsightSample || 0)).toBe(0);
    await expect(page.locator('#contextDiagnosticsTab')).toBeEnabled();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeHidden();
    await expect(page.locator('#contextFilesTab')).toBeEnabled();
    await expect(page.locator('#contextCommandsTab')).toBeEnabled();
    await expect(page.locator('#contextNotesTab')).toBeEnabled();
    await expect(page.locator('#contextWorkspace')).toBeHidden();
    await expect(page.locator('#contextWorkspaceLauncher')).toBeVisible();
    await expect(page.locator('#mobileAppDock')).toBeVisible();
    await expect(page.locator('#mobileCommandToggle')).toBeVisible();
    await expect(page.locator('.split-controls')).toBeHidden();

    const terminalDock = page.locator('[data-mobile-view="workspaces"]');
    const sftpDock = page.locator('#contextFilesTab');
    const commandsDock = page.locator('#contextCommandsTab');
    const metricsDock = page.locator('#contextDiagnosticsTab');
    await expect(terminalDock).toContainText('Terminal');
    await expect(sftpDock).toContainText('Files');
    await expect(commandsDock).toContainText('Commands');
    await expect(metricsDock).toContainText('Diagnostics');
    await expect(sftpDock).toBeEnabled();
    await expect(commandsDock).toBeEnabled();
    await expect(metricsDock).toBeEnabled();

    await page.locator('#contextWorkspaceLauncher').click();
    await sftpDock.click();
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await expect(sftpDock).toHaveAttribute('aria-selected', 'true');

    await page.evaluate(() => {
        const manager = window.sftpFileManager;
        Object.assign(manager.panes.left, {
            loading: false,
            pendingDirectoryRequestId: null,
            pendingDirectoryPath: null,
            files: [
                { name: 'releases', is_dir: true, size: 0 },
                ...Array.from({ length: 30 }, (_, index) => ({
                    name: `mobile-report-${String(index).padStart(2, '0')}.txt`,
                    is_dir: false,
                    size: 12 + index,
                })),
            ],
        });
        manager.updatePathInput('left', manager.panes.left.path);
        manager.renderPane('left');
    });

    const embeddedList = page.locator('#sessionFilesPanel #fmLeftList');
    const embeddedFile = embeddedList.locator('.fm-file-item[data-index="1"]');
    await embeddedFile.click();
    await expect(embeddedFile).toHaveClass(/selected/);

    await page.locator('#mobileMoreBtn').click();
    await expect(page.locator('#headerButtons')).toHaveClass(/is-open/);
    await page.keyboard.press('Escape');
    await expect(page.locator('#headerButtons')).not.toHaveClass(/is-open/);
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await expect(page.locator('#sessionFilesPanel #fmLeftPath')).toHaveValue(
        '/srv/webssh/current',
    );
    await expect(embeddedFile).toHaveClass(/selected/);

    await page.locator('#newTabBtn').click();
    const mobileLauncher = page.locator('.terminal-pane.active .profile-launcher');
    await expect(mobileLauncher).toBeVisible();
    await expect(page.locator('#contextWorkspace')).toBeHidden();
    await expect(page.locator('#mobileCommandToggle')).toBeDisabled();
    await expect(page.locator('[data-mobile-view="commands"]')).toBeEnabled();
    expect(await page.evaluate(() => ({
        interactive: SessionManager.getActiveSession(),
        workspace: SessionManager.getWorkspaceSession(),
        path: window.sftpFileManager.panes.left.path,
        selected: Array.from(window.sftpFileManager.panes.left.selected),
    }))).toEqual({
        interactive: null,
        workspace: 'workspace-linux',
        path: '/srv/webssh/current',
        selected: [1],
    });
    await mobileLauncher.locator('.profile-launcher-return').click();
    await expect(page.locator('.terminal-pane.active .xterm')).toBeVisible();
    await page.locator('#contextWorkspaceLauncher').click();
    await sftpDock.click();
    await expect(page.locator('#sessionFilesPanel #fmLeftPath')).toHaveValue(
        '/srv/webssh/current',
    );
    await expect(embeddedFile).toHaveClass(/selected/);

    const embeddedScrollLayout = await page.evaluate(() => {
        const panel = document.getElementById('sessionFilesPanel');
        const mount = document.getElementById('sessionFilesMount');
        const list = document.getElementById('fmLeftList');
        return {
            panelDisplay: getComputedStyle(panel).display,
            panelHeight: panel.clientHeight,
            mountHeight: mount.clientHeight,
            listClientHeight: list.clientHeight,
            listScrollHeight: list.scrollHeight,
        };
    });
    expect(embeddedScrollLayout.listScrollHeight).toBeGreaterThan(
        embeddedScrollLayout.listClientHeight,
    );

    if (browserName === 'chromium') {
        const embeddedListBox = await embeddedList.boundingBox();
        const touchClient = await page.context().newCDPSession(page);
        const touchX = embeddedListBox.x + (embeddedListBox.width / 2);
        const touchStartY = embeddedListBox.y + Math.min(embeddedListBox.height - 24, 300);
        await touchClient.send('Input.dispatchTouchEvent', {
            type: 'touchStart',
            touchPoints: [{ x: touchX, y: touchStartY }],
        });
        await touchClient.send('Input.dispatchTouchEvent', {
            type: 'touchMove',
            touchPoints: [{ x: touchX + 20, y: touchStartY - 2 }],
        });
        await touchClient.send('Input.dispatchTouchEvent', {
            type: 'touchMove',
            touchPoints: [{ x: touchX + 18, y: touchStartY - 160 }],
        });
        await touchClient.send('Input.dispatchTouchEvent', {
            type: 'touchEnd',
            touchPoints: [],
        });
    } else {
        // CDP touch injection is Chromium-only. Other engines exercise native
        // scrolling in the same compact layout; device swipe QA is separate.
        await embeddedList.hover();
        await page.mouse.wheel(0, 160);
    }
    await expect.poll(() => embeddedList.evaluate(element => element.scrollTop)).toBeGreaterThan(0);
    expect(embeddedScrollLayout.panelDisplay).toBe('flex');
    expect(embeddedScrollLayout.mountHeight).toBeLessThanOrEqual(
        embeddedScrollLayout.panelHeight,
    );

    await metricsDock.click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await expect(metricsDock).toHaveAttribute('aria-selected', 'true');
    await terminalDock.click();
    await expect(page.locator('#contextWorkspace')).toBeHidden();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeHidden();
    await expect(terminalDock).toHaveClass(/active/);

    await page.evaluate(() => {
        TerminalManager.writeOutput(
            'workspace-linux',
            Array.from({ length: 160 }, (_, index) => `mobile history line ${index + 1}`)
                .join('\r\n'),
        );
    });
    await expect.poll(() => page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux']?.[0];
        return TerminalManager.terminals[terminalKey]?.buffer?.active?.baseY || 0;
    })).toBeGreaterThan(0);
    const scrollBeforeTouch = await page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        const terminal = TerminalManager.terminals[terminalKey];
        terminal.scrollToBottom();
        return terminal.buffer.active.viewportY;
    });
    await page.locator('.terminal-pane.active .xterm').evaluate(surface => {
        const eventOptions = {
            bubbles: true,
            cancelable: true,
            pointerType: 'touch',
            pointerId: 41,
            clientX: 180,
        };
        surface.dispatchEvent(new PointerEvent('pointerdown', {
            ...eventOptions,
            clientY: 180,
        }));
        surface.dispatchEvent(new PointerEvent('pointermove', {
            ...eventOptions,
            clientY: 300,
        }));
        surface.dispatchEvent(new PointerEvent('pointerup', {
            ...eventOptions,
            clientY: 300,
        }));
    });
    await expect.poll(() => page.evaluate(() => {
        const terminalKey = TerminalManager.sessionTerminals['workspace-linux'][0];
        return TerminalManager.terminals[terminalKey].buffer.active.viewportY;
    })).toBeLessThan(scrollBeforeTouch);

    await page.locator('#mobileCommandToggle').click();
    await expect(page.locator('#mobileInputBar')).toBeVisible();
    await expect(page.locator('#mobileInputCloseBtn')).toBeVisible();
    await expect(page.locator('#mobileCommandToggle')).toBeHidden();
    const sendHitTarget = await page.locator('#mobileSendBtn').evaluate(element => {
        const rect = element.getBoundingClientRect();
        return document.elementFromPoint(
            rect.left + rect.width / 2,
            rect.top + rect.height / 2,
        )?.closest('button')?.id;
    });
    expect(sendHitTarget).toBe('mobileSendBtn');
    await page.locator('#mobileInputCloseBtn').click();
    await expect(page.locator('#mobileCommandToggle')).toBeVisible();

    await page.locator('#mobileMoreBtn').click();
    await expect(page.locator('#headerButtons')).toHaveAttribute('role', 'dialog');
    await expect(page.locator('#headerButtons')).toHaveAttribute('aria-modal', 'true');
    await expect(page.locator('.main-content')).toHaveAttribute('inert', '');
    await expect(page.locator('#overviewNavBtn')).toBeFocused();
    await expect(page.locator('#manageProfilesBtn')).toBeVisible();
    await expect(page.locator('#fileTransferBtn')).toBeVisible();
    await expect(page.locator('#commandLibraryBtn')).toBeVisible();
    await expect(page.locator('#mobileToolsAction')).toContainText('Notes');
    await page.locator('#accountBtnHeader').focus();
    await page.keyboard.press('Tab');
    await expect(page.locator('#overviewNavBtn')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#headerButtons')).not.toHaveClass(/is-open/);
    await expect(page.locator('.main-content')).not.toHaveAttribute('inert', '');
    await expect(page.locator('#mobileMoreBtn')).toBeFocused();
    await page.locator('#contextWorkspaceLauncher').click();
    await commandsDock.click();
    await expect(page.locator('#sessionCommandsPanel')).toBeVisible();
    await expect(commandsDock).toHaveAttribute('aria-selected', 'true');
    await page.evaluate(() => window.showNotification(
        'Connected to testuser@host.example',
        'success',
        10000,
    ));
    const mobileToastGeometry = await page.evaluate(() => {
        const toast = document.querySelector('.notification');
        const toolsHeader = document.querySelector('.context-workspace-header');
        const toastBox = toast.getBoundingClientRect();
        const headerBox = toolsHeader.getBoundingClientRect();
        return {
            separated: toastBox.bottom <= headerBox.top || toastBox.top >= headerBox.bottom,
            toastRight: toastBox.right,
            viewportWidth: innerWidth,
        };
    });
    expect(mobileToastGeometry.separated).toBe(true);
    expect(mobileToastGeometry.toastRight).toBeLessThanOrEqual(
        mobileToastGeometry.viewportWidth,
    );
    // Measure only after the panel's slide-in has settled; mid-transition boxes are fractional.
    await expect.poll(() => page.locator('#sessionCommandsPanel').evaluate(element => (
        document.getAnimations().some(animation => animation.playState === 'running'
            && animation.effect?.getTiming().iterations !== Infinity
            && animation.effect?.target?.contains?.(element)) ? Infinity
            : element.getBoundingClientRect().right
    ))).toBeLessThanOrEqual(360);
    const commandsGeometry = await page.locator('#sessionCommandsPanel').evaluate(element => ({
        left: element.getBoundingClientRect().left,
        right: element.getBoundingClientRect().right,
        width: element.getBoundingClientRect().width,
    }));
    expect(commandsGeometry.left).toBeGreaterThanOrEqual(0);
    expect(commandsGeometry.right).toBeLessThanOrEqual(360);
    expect(commandsGeometry.width).toBeGreaterThanOrEqual(320);
    await expect(page.locator('header.header')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);

    await page.evaluate(() => {
        window.__workspaceResizeContinuity = 'preserved-without-reload';
    });
    if (captureAssetsEnabled()) {
        await reviewScreenshot(page, {
            path: capturePath('session-mobile-commands-context.png'),
            animations: 'disabled',
            caret: 'hide',
        });
    }

    await page.setViewportSize({ width: 900, height: 800 });
    await expect.poll(() => page.evaluate(() => window.workspaceLayoutController?.getState().mode))
        .toBe('tablet');
    await expect(page.locator('#contextCommandsTab')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#sessionCommandsPanel')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Workspaces', exact: true })).toBeVisible();
    await expect(page.locator('#fileTransferBtn')).toBeVisible();
    await expect(page.locator('#fileTransferBtn')).toHaveAccessibleName('Files');
    await expect(page.locator('#manageProfilesBtn')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Commands', exact: true })).toBeVisible();
    expect(await page.evaluate(() => window.__workspaceResizeContinuity)).toBe('preserved-without-reload');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(900);

    await page.setViewportSize({ width: 1280, height: 800 });
    await expect.poll(() => page.evaluate(() => window.workspaceLayoutController?.getState().mode))
        .toBe('desktop');
    await expect(page.locator('#contextCommandsTab')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#sessionCommandsPanel')).toBeVisible();
    expect(await page.evaluate(() => window.__workspaceResizeContinuity)).toBe('preserved-without-reload');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(1280);
    await assertNoExternalRequests(page);
});

for (const width of [360, 1920]) {
    test(`command management stays compact without session actions at ${width}px`, async ({ page }) => {
        await page.setViewportSize({ width, height: width === 360 ? 640 : 1080 });
        await login(page);
        await seedLinuxSession(page);
        await page.evaluate(() => window.CommandLibrary.openLibrary());
        const panel = page.locator('#commandLibraryPanel');
        await expect(panel).toBeVisible();
        await expect(panel.locator('#commandWorkspaceTarget, .cmd-execute')).toHaveCount(0);
        await expect(panel.getByRole('button', { name: 'Open connections', exact: true })).toHaveCount(0);
        const geometry = await page.evaluate(() => ({
            panelWidth: document.getElementById('commandLibraryPanel').getBoundingClientRect().width,
            bodyWidth: document.querySelector('.command-workspace-body').getBoundingClientRect().width,
            pageWidth: document.documentElement.scrollWidth,
        }));
        expect(geometry.panelWidth).toBeGreaterThan(geometry.bodyWidth * 0.85);
        expect(geometry.panelWidth).toBeLessThanOrEqual(geometry.bodyWidth + 1);
        expect(geometry.pageWidth).toBeLessThanOrEqual(width);
        if (captureAssetsEnabled()) {
            await page.screenshot({ path: capturePath(`commands-${width}.png`) });
        }
        if (width === 360) {
            // Opening the library refreshes its catalog. Drain that response
            // before replacing it with the deliberate 95-command scroll fixture.
            await page.evaluate(() => new Promise(resolve => window.socket.emit('list_commands', {os_filter: null}, resolve)));
            await page.locator('#commandImpactFilter').selectOption('all');
            await page.evaluate(() => {
                const original = window.CommandLibrary.commands[0];
                window.CommandLibrary.setCommands(Array.from({ length: 95 }, (_, index) => ({
                    ...original, id: `scroll-${index}`, name: `Command ${index}`,
                })));
            });
            for (const expectedCount of [80, 95]) {
                await panel.locator('.command-row').last().scrollIntoViewIfNeeded();
                // Scrolling schedules a chunk; wait for its rows before choosing
                // the next last row. Both scroll containers may advance a chunk.
                await expect.poll(() => panel.locator('.command-row').count()).toBeGreaterThanOrEqual(expectedCount);
            }
            await expect(panel.locator('.command-row')).toHaveCount(95);
            const action = panel.locator('.command-row').last().locator('button').first();
            await action.scrollIntoViewIfNeeded();
            await expect(action).toBeInViewport();
        }
    });
}

test('focus cannot scroll the panes behind the tabs and notifications leave the tools free', async ({ page }) => {
    await page.setViewportSize({width: 1100, height: 700});
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsState')).toHaveText('Live');
    const scrolled = await page.evaluate(() => ['.main-content', '.workspace'].map(selector => {
        const element = document.querySelector(selector);
        element.scrollTop = 200;
        return [getComputedStyle(element).overflow, element.scrollTop];
    }));
    expect(scrolled).toEqual([['clip', 0], ['clip', 0]]);
    await page.evaluate(() => window.socket.disconnect());
    const tools = await page.locator('#contextWorkspaceTabs').boundingBox();
    const tabs = await page.locator('.session-tabs-row').boundingBox();
    // The notification slides in from the right edge.
    await expect.poll(async () => {
        const notice = await page.locator('.notification').first().boundingBox();
        return notice.x + notice.width <= tools.x && notice.y >= tabs.y + tabs.height;
    }).toBe(true);
});

test('hosts and session tools open and close with one motion', async ({ page }) => {
    await page.setViewportSize({width: 1600, height: 900});
    await page.emulateMedia({reducedMotion: 'no-preference'});
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextWorkspaceClose').click();
    await expect(page.locator('#contextFilesPanel')).toBeHidden();
    const slide = (button, edge) => page.evaluate(async ([selector, side]) => {
        const terminal = document.querySelector('.terminal-area');
        const positions = () => terminal.getBoundingClientRect()[side];
        const start = positions();
        document.querySelector(selector).click();
        const motions = document.getAnimations()
            .filter(motion => ['margin-left', 'grid-template-columns'].includes(motion.transitionProperty)
                && motion.effect.target.contains(terminal));
        const timing = motions.map(motion => {
            const {duration, easing} = motion.effect.getComputedTiming();
            return `${duration} ${easing}`;
        });
        motions.forEach(motion => { motion.pause(); motion.currentTime = 80; });
        const middle = positions();
        motions.forEach(motion => motion.finish());
        return {timing, moved: middle !== start && middle !== positions()};
    }, [button, edge]);
    const hosts = await slide('#toggleHostRail', 'left');
    const tools = await slide('#contextFilesTab', 'right');
    const closing = await slide('#contextWorkspaceClose', 'right');
    expect(hosts.timing).toHaveLength(1);
    expect(hosts.moved).toBe(true);
    expect(tools).toEqual(hosts);
    expect(closing).toEqual(hosts);
    await expect(page.locator('#contextFilesPanel')).toBeHidden();

    await page.emulateMedia({reducedMotion: 'reduce'});
    expect(await slide('#contextFilesTab', 'right')).toEqual({timing: [], moved: false});
});

test('workspace tools resume after repeated transport interruptions', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    const files = page.locator('#sessionFilesMount');
    for (let cycle = 0; cycle < 3; cycle++) {
        if (!await files.isVisible()) await page.locator('#contextFilesTab').click();
        await expect(files).toBeVisible();
        await page.evaluate(() => window.socket.disconnect());
        await expect(files).toBeVisible();
        await expect(files.locator('.fm-file-item').first()).toBeVisible();
        await expect(files.locator('.fm-embedded-mode')).toHaveAttribute('inert', '');
        await expect(page.locator('#sessionFilesStatus')).toContainText('Reconnecting');
        await page.evaluate(() => { window.socket.connect(); });
        await expect.poll(() => page.evaluate(() => window.socket.connected)).toBe(true);
        if (!await files.isVisible()) await page.locator('#contextFilesTab').click();
        await expect(files).toBeVisible();
        await expect(files.locator('.fm-file-item').first()).toBeVisible();
        await expect(files.locator('.fm-embedded-mode')).not.toHaveAttribute('inert', '');
        await page.locator('#contextDiagnosticsTab').click();
        await expect(page.locator('#sessionDiagnosticsState')).toHaveText('Live');
        await page.evaluate(() => window.socket.disconnect());
        await expect(page.locator('#sessionDiagnosticsState')).toContainText('Reconnecting');
        await expect(page.locator('#sessionDiagnosticsRefresh')).toBeDisabled();
        await page.evaluate(() => { window.socket.connect(); });
        await expect(page.locator('#sessionDiagnosticsState')).toHaveText('Live');
        await page.locator('#contextCommandsTab').click();
        await expect(page.locator('#sessionCommandsPanel').getByRole('button', {name: 'Open connections', exact: true})).toHaveCount(0);
        const sudo = page.locator('.session-command-sudo-input');
        await sudo.check();
        await page.locator('#sessionCommandsPanel').getByRole('button', {name: 'Insert', exact: true}).first().click();
        const sent = await page.evaluate(() => window.__workspaceEvents.filter(item => item.event === 'ssh_input').at(-1)?.payload);
        expect(sent.session_id).toBe('workspace-linux');
        expect(sent.data).toMatch(/^sudo\s/);
        expect(sent.data).not.toMatch(/[\r\n]/);
    }
    await assertNoExternalRequests(page);
});

for (const reconnecting of [false, true]) {
test(`account settings navigation does not warn for an active SSH session (reconnecting: ${reconnecting})`, async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    if (reconnecting) await page.evaluate(() => window.socket.disconnect());
    const dialogs = [];
    page.on('dialog', async dialog => {
        dialogs.push(dialog.type());
        await dialog.accept();
    });
    await page.locator('#accountBtnHeader').click();
    if (reconnecting) await page.locator('#accountSettingsBtn').press('Enter');
    else await page.locator('#accountSettingsBtn').click();
    await expect(page).toHaveURL(/\/settings#preferences$/);
    expect(dialogs).toEqual([]);
});
}

test('host context shares the notes header without taking an editor column', async ({ page }, testInfo) => {
    await page.setViewportSize({width: 1440, height: 900});
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextNotesTab').click();
    for (const width of [1440, 1024]) {
        await page.setViewportSize({width, height: 900});
        const panel = page.locator('#contextNotesPanel');
        const notes = page.locator('#notepadPanel');
        await expect(notes).toBeVisible();
        await expect(notes.locator('.workspace-drawer-header #activeHostContextBtn')).toBeVisible();
        await expect.poll(async () => {
            const outer = await panel.boundingBox();
            const inner = await notes.boundingBox();
            return outer.width - inner.width;
        }).toBeLessThan(4);
    }
    await reviewScreenshot(page, {path: testInfo.outputPath('notes-header.png')});
});

test('account settings navigation still protects unsaved notes', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextNotesTab').click();
    await page.evaluate(() => window.socket.disconnect());
    await page.locator('#sessionNotepad').fill('Unsaved offline note');
    const dialogPromise = page.waitForEvent('dialog').then(async dialog => {
        const type = dialog.type();
        await dialog.dismiss();
        return type;
    });
    await page.locator('#accountBtnHeader').click();
    await page.locator('#accountSettingsBtn').click();
    expect(await dialogPromise).toBe('beforeunload');
    await expect(page).toHaveURL(/\/$/);
    await expect(page.locator('#sessionNotepad')).toHaveValue('Unsaved offline note');
});

test('desktop-to-mobile resize is not mistaken for an open virtual keyboard', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextNotesTab').click();
    await page.locator('#sessionNotepad').focus();

    await page.setViewportSize({ width: 360, height: 640 });
    await expect.poll(() => page.evaluate(() => window.workspaceLayoutController?.getState().mode))
        .toBe('mobile');
    await expect(page.locator('body')).not.toHaveClass(/keyboard-open/);
    await expect(page.locator('header.header')).toBeVisible();
    await expect(page.locator('#contextWorkspace')).toBeHidden();
    await expect(page.locator('#contextNotesPanel')).toBeHidden();
    await expect(page.locator('#contextWorkspaceLauncher')).toBeVisible();
    await expect(page.locator('#mobileAppDock')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);

    await page.locator('#mobileMoreBtn').click();
    await page.locator('#mobileToolsAction').click();
    await expect(page.locator('#contextNotesPanel')).toBeVisible();
    await expect(page.locator('#contextWorkspaceClose')).toBeVisible();
    await page.locator('[data-mobile-view="workspaces"]').click();
    await expect(page.locator('#contextNotesPanel')).toBeHidden();
    await expect(page.locator('header.header')).toBeVisible();
    await expect(page.locator('.terminal-pane.active')).toBeVisible();
    await assertNoExternalRequests(page);
});

test('wide workspace keeps embedded SFTP closed when the session probe fails', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page, { sftpAvailable: false });

    await expect.poll(() => page.evaluate(() => window.__workspaceEvents.filter(
        event => event.event === 'probe_session_sftp',
    ).length)).toBe(1);
    await expect(page.locator('#contextFilesTab')).toBeEnabled();
    await expect(page.locator('#sessionFilesPanel')).toBeHidden();
    await expect(page.locator('#contextDiagnosticsTab')).toBeEnabled();
    await expect(page.locator('#contextDiagnosticsTab')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await page.locator('#contextFilesTab').click();
    await expect(page.locator('#sessionFilesPanel')).toBeVisible();
    await expect(page.locator('#sessionFilesStatus')).toContainText('SFTP is not available');
    await assertNoExternalRequests(page);
});

test('manual context choice wins while SFTP capability is still probing', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page, { sftpProbeDelayMs: 500 });

    await page.locator('#contextNotesTab').click();
    await expect(page.locator('#contextNotesTab')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#contextFilesTab')).toBeEnabled({ timeout: 3000 });
    await expect(page.locator('#contextNotesTab')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#notepadPanel')).toBeVisible();
    await assertNoExternalRequests(page);
});

test('desktop context width survives a page reload without affecting mobile layout', async ({ page }) => {
    await login(page);
    await page.evaluate(() => {
        localStorage.setItem('webssh.workspace.contextWidth', '512');
    });
    await page.reload();
    await openWorkspace(page);
    await page.locator('#contextNotesTab').click();

    await expect(page.locator('#contextWorkspace')).toBeVisible();
    await expect.poll(() => page.locator('#contextWorkspace').evaluate(
        element => Math.round(element.getBoundingClientRect().width),
    )).toBe(588);

    await page.setViewportSize({ width: 360, height: 640 });
    await expect.poll(() => page.evaluate(() => window.workspaceLayoutController?.getState().mode))
        .toBe('mobile');
    await expect(page.locator('#contextWorkspaceResizer')).toBeHidden();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    await assertNoExternalRequests(page);
});

test('automatic context width follows live desktop resizes without a reload', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await login(page);
    await page.evaluate(() => {
        localStorage.removeItem('webssh.workspace.contextWidth');
        localStorage.removeItem('webssh.workspace.contextWidthMode');
    });
    await page.reload();
    await openWorkspace(page);
    await page.locator('#contextNotesTab').click();

    const contextWidth = () => page.locator('#contextWorkspace').evaluate(
        element => Math.round(element.getBoundingClientRect().width),
    );
    await expect.poll(contextWidth).toBe(416);
    await expect.poll(() => page.evaluate(
        () => window.workspaceLayoutController?.getContextWidthMode(),
    )).toBe('auto');

    await page.setViewportSize({ width: 1920, height: 1080 });
    await expect.poll(contextWidth).toBe(416);

    await page.setViewportSize({ width: 3440, height: 1440 });
    await expect.poll(contextWidth).toBe(416);

    await page.setViewportSize({ width: 1280, height: 900 });
    await expect.poll(contextWidth).toBe(416);
    await assertNoExternalRequests(page);
});
