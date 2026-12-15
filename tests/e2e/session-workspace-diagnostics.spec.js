const { test, expect } = require('playwright/test');
const { login, assertNoExternalRequests, reviewScreenshot } = require('./helpers');
const { captureAssetsEnabled, capturePath, pngSize, seedLinuxSession } = require('./session-workspace-fixture');

test.use({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 4 / 3,
});

test('partial telemetry shows only metrics returned by the device', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page, { partialMetrics: true, sftpAvailable: false });

    await expect(page.locator('#contextDiagnosticsTab')).toBeEnabled();
    if (!await page.locator('#contextDiagnosticsPanel').isVisible()) await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsMemoryMetric')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsCpuMetric')).toBeHidden();
    await expect(page.locator('#sessionDiagnosticsDiskMetric')).toBeHidden();
    await expect(page.locator('#sessionDiagnosticsOs')).toBeHidden();
    await assertNoExternalRequests(page);
});

async function openDiagnosticDetails(page) {
    for (const id of ['sessionDiagnosticsHistory', 'sessionDiagnosticsTechnical']) {
        if (!await page.locator(`#${id}`).evaluate(element => element.open)) {
            await page.locator(`#${id} > summary`).click();
        }
    }
}

test('diagnostics canvas renders correlated inventory and keeps controls clipboard-only', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await expect(page.locator('header.header')).toHaveCount(1);

    expect(await page.evaluate(() => window.__workspaceExpandedRequests || 0)).toBe(0);
    const diagnosticsTab = page.locator('#contextDiagnosticsTab');
    await expect(diagnosticsTab).toBeEnabled();
    await diagnosticsTab.click();
    await openDiagnosticDetails(page);

    await expect(diagnosticsTab).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();

    const drawerWidth = await page.locator('.context-workspace-panels').evaluate(
        element => element.getBoundingClientRect().width,
    );
    expect(drawerWidth).toBe(340);
    expect(await page.locator('.session-diagnostics-drawer').evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
    for (const selector of [
        '#sessionDiagnosticsCpuMetric',
        '#sessionDiagnosticsMemoryMetric',
        '#sessionDiagnosticsDiskMetric',
        '#sessionDiagnosticsLoadMetric',
    ]) {
        await expect(page.locator(selector)).toBeVisible();
    }
    await expect(page.locator('#sessionDiagnosticsPressureChart')).toBeVisible();
    await page.locator('#sessionDiagnosticsNetworkSection summary').click();
    await expect(page.locator('#sessionDiagnosticsNetworkChart')).toBeVisible({ timeout: 6000 });
    await expect(page.locator('#sessionDiagnosticsProcessesSection')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsCpuProcesses')).toContainText('postgres');
    await expect(page.locator('#sessionDiagnosticsMemoryProcesses')).toContainText('redis-server');
    await expect(page.locator('.session-process-percent .session-diagnostics-bar > span')).toHaveCount(3);
    await page.locator('[data-diagnostics-view="systemd"]').click();
    await expect(page.locator('#sessionDiagnosticsSystemdSection')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsSystemdServices tr')).toHaveCount(3);
    await expect(page.locator('#sessionDiagnosticsSystemdServices')).toContainText('nginx.service');
    await expect(page.locator('#sessionDiagnosticsSystemdServices')).toContainText('backup.service');
    await expect(page.locator('#sessionDiagnosticsSystemdServices')).toContainText('cleanup.service');
    await page.locator('[data-diagnostics-view="docker"]').click();
    await expect(page.locator('#sessionDiagnosticsDockerSection')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsDockerContainers tr')).toHaveCount(2);
    await expect(page.locator('#sessionDiagnosticsDockerContainers')).toContainText('webssh');
    await expect(page.locator('#sessionDiagnosticsDockerContainers')).toContainText('worker');

    if (captureAssetsEnabled()) {
        const screenshotPath = capturePath('session-diagnostics.png');
        await reviewScreenshot(page, {
            path: screenshotPath,
            animations: 'disabled',
            caret: 'hide',
        });
        expect(pngSize(screenshotPath)).toEqual({ width: 2560, height: 1440 });
    }

    await page.locator('[data-diagnostics-view="systemd"]').click();
    const services = page.locator('#sessionDiagnosticsSystemdServices tr');
    const search = page.locator('#sessionDiagnosticsSystemdSearch');
    await search.fill('backup');
    await expect(services).toHaveCount(1);
    await expect(services).toContainText('backup.service');
    await search.fill('');
    await page.locator('[data-systemd-filter="failed"]').click();
    await expect(services).toHaveCount(1);
    await expect(services).toContainText('backup.service');
    await page.locator('[data-systemd-filter="inactive"]').click();
    await expect(services).toHaveCount(1);
    await expect(services).toContainText('cleanup.service');
    await page.locator('[data-systemd-filter="all"]').click();
    await expect(services).toHaveCount(3);

    const backupRow = services.filter({ hasText: 'backup.service' });
    await backupRow.getByRole('button', { name: 'Restart for backup.service' }).click();
    await expect.poll(() => page.evaluate(() => window.__workspaceClipboard)).toBe(
        'sudo systemctl restart -- backup.service',
    );
    await expect(page.locator('#sessionDiagnosticsClipboardFeedback')).toHaveText(
        'Command copied: Restart backup.service',
    );
    const clipboardNotification = page.locator('.notification-success').filter({
        hasText: 'Command copied to clipboard',
    });
    await expect(clipboardNotification).toBeVisible();
    await expect.poll(() => clipboardNotification.evaluate(element => {
        const bounds = element.getBoundingClientRect();
        const topmost = document.elementFromPoint(
            bounds.left + (bounds.width / 2),
            bounds.top + (bounds.height / 2),
        );
        return topmost === element || element.contains(topmost);
    }), { timeout: 1500 }).toBe(true);
    expect(await page.evaluate(() => window.__workspaceEvents.filter(({ event }) => (
        event !== 'request_session_runtime_inventory'
        && /systemd|service.*(start|stop|restart)/i.test(event)
    )))).toEqual([]);

    await expect.poll(() => page.evaluate(() => window.__workspaceChartSamples?.pressure || 0), {
        timeout: 6000,
    }).toBeGreaterThan(2);
    const preservedHistory = await page.evaluate(() => window.__workspaceChartSamples.pressure);
    await page.locator('#contextWorkspaceClose').click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeHidden();
    await expect(diagnosticsTab).toHaveAttribute('aria-selected', 'false');
    await diagnosticsTab.click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await expect.poll(() => page.evaluate(() => window.__workspaceChartSamples?.pressure || 0)).toBeGreaterThanOrEqual(
        preservedHistory,
    );

    const beforeRefresh = await page.evaluate(() => window.__workspaceInventoryRequests);
    await page.evaluate(() => { window.__workspaceInventoryMode = 'generic'; });
    await page.locator('#sessionDiagnosticsRefresh').click();
    await expect.poll(() => page.evaluate(() => window.__workspaceInventoryRequests)).toBe(beforeRefresh + 1);
    await expect(page.locator('#sessionDiagnosticsState')).toHaveText('Live');
    await expect(page.locator('#sessionDiagnosticsLastUpdated')).toContainText('Inventory stale');
    await expect(page.locator('#sessionDiagnosticsServiceSummary')).toContainText('Stale');
    await expect(page.locator('#sessionDiagnosticsContainerSummary')).toContainText('Stale');
    await expect(page.locator('#sessionDiagnosticsSystemdServices tr')).toHaveCount(3);
    await expect(page.locator('#sessionDiagnosticsDockerContainers tr')).toHaveCount(2);

    await page.evaluate(() => { window.__workspaceInventoryMode = 'permission'; });
    await page.locator('#sessionDiagnosticsRefresh').click();
    await expect(page.locator('#sessionDiagnosticsPermissions')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsPermissionList')).toContainText(
        'systemd service details are restricted',
    );
    await expect(page.locator('#sessionDiagnosticsSystemdSection')).toBeHidden();
    await expect(page.locator('#sessionDiagnosticsServiceSummary')).toHaveText('Details unavailable for this session');
    await page.locator('[data-diagnostics-view="docker"]').click();
    await expect(page.locator('#sessionDiagnosticsDockerSection')).toBeVisible();

    await page.evaluate(() => SessionManager.removeSessionUI('workspace-linux'));
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeHidden();
    await page.evaluate(() => {
        window.__workspaceInventoryMode = 'full';
        window.__createWorkspaceSession();
    });
    await expect(page.locator('#contextDiagnosticsTab')).toBeEnabled();
    await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await expect.poll(() => page.evaluate(limit => {
        const samples = window.__workspaceChartSamples?.pressure;
        return Number.isInteger(samples) && samples > 0 && samples < limit;
    }, preservedHistory)).toBe(true);
    await assertNoExternalRequests(page);
});

test('diagnostics charts keep stable dimensions across primary workspace navigation', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextDiagnosticsTab').click();
    await openDiagnosticDetails(page);
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await page.locator('#sessionDiagnosticsNetworkSection summary').click();
    await expect(page.locator('#sessionDiagnosticsNetworkChart')).toBeVisible({ timeout: 6000 });

    const canvases = page.locator([
        '#sessionDiagnosticsPressureChart',
        '#sessionDiagnosticsNetworkChart',
    ].join(', '));
    const dimensions = () => canvases.evaluateAll(elements => elements.map(canvas => ({
        clientWidth: canvas.clientWidth,
        clientHeight: canvas.clientHeight,
        width: canvas.width,
        height: canvas.height,
        styleWidth: canvas.style.width,
        styleHeight: canvas.style.height,
    })));
    // Opening <details> schedules a chart redraw on the next animation frame.
    // Wait for both backing buffers instead of capturing the HTML defaults.
    await expect.poll(() => canvases.evaluateAll(elements => elements.every(canvas =>
        canvas.width === Math.round(canvas.clientWidth * window.devicePixelRatio)
        && canvas.height === Math.round(canvas.clientHeight * window.devicePixelRatio)
    ))).toBe(true);
    const initial = await dimensions();
    expect(initial).toHaveLength(2);
    expect(initial.every(({ clientWidth, clientHeight }) => clientWidth > 0 && clientHeight > 0)).toBe(true);
    expect(initial.every(({ styleWidth, styleHeight }) => !styleWidth && !styleHeight)).toBe(true);

    for (let iteration = 0; iteration < 4; iteration += 1) {
        await page.locator('#fileTransferBtn').click();
        await expect(page.locator('#sftpFileManager')).toBeVisible();
        await page.evaluate(() => new Promise(resolve => {
            window.dispatchEvent(new Event('themeChanged'));
            requestAnimationFrame(() => requestAnimationFrame(resolve));
        }));
        await page.locator('#workspaceNavBtn').click();
        await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(resolve)));
    }

    await expect.poll(dimensions).toEqual(initial);
    await assertNoExternalRequests(page);
});

test('compact breakpoints close diagnostics until the user reopens session tools', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    await expect(page.locator('#contextDiagnosticsTab')).toBeEnabled();
    await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await expect.poll(() => page.evaluate(() => window.__workspaceExpandedRequests || 0), {
        timeout: 6000,
    }).toBeGreaterThan(0);

    const beforeResize = await page.evaluate(() => window.__workspaceExpandedRequests);
    await page.setViewportSize({ width: 800, height: 900 });
    await expect(page.locator('#contextWorkspace')).toBeHidden();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeHidden();
    await expect(page.locator('#contextWorkspaceLauncher')).toBeVisible();

    await page.locator('#contextWorkspaceLauncher').click();
    await expect(page.locator('#sessionDiagnosticsOverlay')).toBeVisible();
    await expect.poll(() => page.evaluate(() => window.__workspaceExpandedRequests), {
        timeout: 6000,
    }).toBeGreaterThan(beforeResize);
    await expect(page.locator('#sessionDiagnosticsState')).toHaveText('Live');
    await assertNoExternalRequests(page);
});

for (const width of [360, 1920]) {
    test(`command drafts and scroll follow active session at ${width}px`, async ({ page }) => {
        await page.setViewportSize({width, height: width === 360 ? 740 : 1080});
        await login(page);
        await seedLinuxSession(page);
        await page.evaluate(() => {
            window.CommandSetManager.setCommandSets([]);
            window.CommandLibrary.setCommands(Array.from({length: 30}, (_, index) => ({
                id: `draft-${index}`, name: `Service ${index}`, command: 'systemctl status',
                parameters: 'webssh', description: 'Service state', os: ['linux'],
            })));
            SessionManager.createSession({session_id: 'second-draft', host: 'second.example', username: 'ops', port: 22});
            SessionManager.switchSession('workspace-linux');
            window.workspaceLayoutController.openContext('commands', 'user');
        });
        const search = page.locator('.session-command-search');
        await search.fill('Service');
        const row = page.locator('.session-command-item').nth(8);
        await row.locator('summary').click();
        await row.locator('input').fill('nginx --no-pager');
        await page.locator('.session-command-sudo-input').check();
        await expect(row.locator('code')).toHaveText('sudo systemctl status nginx --no-pager');
        await row.scrollIntoViewIfNeeded();
        const top = await page.locator('.session-command-results').evaluate(el => el.scrollTop);
        await page.evaluate(() => SessionManager.switchSession('second-draft'));
        await expect(search).toHaveValue('Service');
        await expect(row.locator('input')).toHaveValue('nginx --no-pager');
        expect(await page.locator('.session-command-results').evaluate(el => el.scrollTop)).toBeCloseTo(top, 0);
        await row.getByRole('button', {name: 'Insert', exact: true}).click();
        const sent = await page.evaluate(() => window.__workspaceEvents.filter(item => item.event === 'ssh_input').at(-1)?.payload);
        expect(sent).toEqual({session_id: 'second-draft', data: 'sudo systemctl status nginx --no-pager'});
        expect(await page.evaluate(() => window.CommandLibrary.commands[8].parameters)).toBe('webssh');
        if (captureAssetsEnabled()) {
            await page.screenshot({ path: capturePath(`parameters-${width}.png`) });
        }
        if (width < 1024) await page.locator('#contextWorkspaceLauncher').click();
        await row.getByRole('button', {name: 'Restore saved parameters'}).click();
        await expect(row.locator('input')).toHaveValue('webssh');
        await expect(row.locator('code')).toHaveText('sudo systemctl status webssh');
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    });
}

test('Files retains stale rows through a failed refresh and retry', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page);
    if (!await page.locator('#sessionFilesPanel').isVisible()) await page.locator('#contextFilesTab').click();
    const rows = page.locator('#sessionFilesMount .fm-file-item');
    await expect(rows).toHaveCount(5);
    const previousRows = await rows.allTextContents();
    await page.evaluate(() => {
        const emit = window.socket.emit.bind(window.socket);
        let fail = true;
        window.socket.emit = function failOneDirectory(event, ...args) {
            if (event === 'list_directory' && fail) {
                fail = false;
                const payload = args[0];
                queueMicrotask(() => window.socket.listeners('error').forEach(listener => listener({
                    operation: 'list_directory', source_id: payload.source_id,
                    request_id: payload.request_id, path: payload.remote_path, cursor: 0,
                    error: 'Temporary directory failure',
                })));
                return window.socket;
            }
            return emit(event, ...args);
        };
        window.socket.disconnect();
    });
    await expect(page.locator('#sessionFilesStatus')).toContainText('Reconnecting');
    expect(await rows.allTextContents()).toEqual(previousRows);
    await page.evaluate(() => { window.socket.connect(); });
    await expect(page.locator('#sessionFilesStatus')).toContainText('Could not refresh');
    // The panel names the reason; a toast would cover its Reload button.
    await expect(page.locator('#sessionFilesStatus')).toContainText('Temporary directory failure');
    await expect(page.locator('#notificationContainer')).not.toContainText('Temporary directory failure');
    await expect(page.locator('#sessionFilesMount .fm-embedded-mode')).toHaveAttribute('inert', '');
    expect(await rows.allTextContents()).toEqual(previousRows);
    if (captureAssetsEnabled()) {
        await page.screenshot({ path: capturePath('files-stale-retry.png') });
    }
    // Other messages may cover the button and stay while the pointer is on them, so a click has to wait until they are gone.
    await expect(page.locator('#notificationContainer .notification')).toHaveCount(0, {timeout: 15000});
    await page.locator('#sessionFilesStatus').getByRole('button', {name: 'Reload', exact: true}).click();
    await expect(page.locator('#sessionFilesStatus')).toBeHidden();
    await expect(page.locator('#sessionFilesMount .fm-embedded-mode')).not.toHaveAttribute('inert', '');
    await expect(rows).toHaveCount(5);
});

test.describe('mobile session header touch interaction', () => {
    test.use({hasTouch: true, viewport: {width: 390, height: 844}});

    test('header opens the session chooser from Commands and preserves the terminal', async ({page}) => {
        await login(page);
        await seedLinuxSession(page);
        await page.locator('[data-mobile-view="commands"]').tap();
        await expect(page.locator('#commandWorkspaceModal')).toBeVisible();
        const summary = page.locator('#mobileSessionSummary');
        await expect(summary).toBeEnabled();
        await summary.tap();
        await expect(page.locator('#commandWorkspaceModal')).toBeHidden();
        const launcher = page.locator('.terminal-pane.active .profile-launcher');
        await expect(launcher).toBeVisible();
        await expect(launcher.locator('.profile-launcher-return')).toBeVisible();
        await expect(page.locator('#sessionTabs .session-tab')).toHaveCount(1);
        await launcher.locator('.profile-launcher-return').tap();
        await expect(page.locator('.terminal-pane.active .xterm')).toBeVisible();
        await assertNoExternalRequests(page);
    });
});

test('diagnostics explains high load and keeps metric and inventory timestamps distinct', async ({ page }, testInfo) => {
    await login(page);
    await seedLinuxSession(page, { highLoad: true });
    await page.locator('#contextDiagnosticsTab').click();
    await openDiagnosticDetails(page);
    await expect(page.locator('#sessionDiagnosticsLoadValue')).toHaveText('133.3%');
    await expect(page.locator('#sessionDiagnosticsAssessment')).not.toHaveAttribute('open');
    await expect(page.locator('#sessionDiagnosticsFindings')).toBeHidden();
    const metricsHeight = await page.locator('.session-diagnostics-primary-grid').evaluate(el => el.getBoundingClientRect().height);
    expect(metricsHeight).toBeLessThan(220);
    await page.locator('#sessionDiagnosticsAssessment summary').click();
    await expect(page.locator('#sessionDiagnosticsLoadDetail')).toContainText('4.00 / 3.00 / 2.00');
    await expect(page.locator('#sessionDiagnosticsFindings')).toContainText('I/O');
    await expect(page.locator('#sessionDiagnosticsPressureScale')).toHaveText('133.3%');
    await expect(page.locator('#sessionDiagnosticsMetricsUpdated')).toContainText('Measurements received');
    await expect(page.locator('#sessionDiagnosticsLastUpdated')).toContainText('Inventory updated');
    await expect(page.locator('#sessionDiagnosticsHistoryCaption')).toContainText('samples over', { timeout: 6500 });
    await expect(page.locator('#sessionDiagnosticsCpuValue')).toContainText('%');
    await page.locator('#sessionDiagnosticsAssessment summary').click();
    await page.locator('#sessionDiagnosticsCpuProcesses').scrollIntoViewIfNeeded();
    await expect(page.locator('#sessionDiagnosticsCpuProcesses')).toBeInViewport();
    await expect.poll(() => page.evaluate(() => window.__workspaceChartSamples?.pressure || 0), { timeout: 6500 }).toBeGreaterThan(2);
    await reviewScreenshot(page, { path: testInfo.outputPath('diagnostics-high-load.png') });
    await page.locator('#contextWorkspace').screenshot({ path: testInfo.outputPath('diagnostics-panel.png') });
    await page.locator('[data-diagnostics-view="systemd"]').click();
    await expect(page.locator('#sessionDiagnosticsSystemdSection')).toBeVisible();
    await expect(page.locator('#sessionDiagnosticsProcessesSection')).toBeHidden();
    await page.locator('[data-diagnostics-view="systemd"]').press('ArrowRight');
    await expect(page.locator('#sessionDiagnosticsDockerSection')).toBeVisible();
    await page.locator('[data-diagnostics-view="processes"]').click();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('#contextWorkspaceLauncher').click();
    await page.locator('#sessionDiagnosticsAssessment summary').click();
    await expect(page.locator('#sessionDiagnosticsFindings')).toBeVisible();
    await page.locator('#sessionDiagnosticsAssessment summary').click();
    await expect(page.locator('#sessionDiagnosticsCpuValue')).toContainText('%', { timeout: 6500 });
    await expect(page.locator('#sessionDiagnosticsCpuMetric')).toBeVisible({ timeout: 6500 });
    const headerHeight = await page.locator('.session-diagnostics-header').evaluate(el => el.getBoundingClientRect().height);
    expect(headerHeight).toBeLessThan(190);
    await reviewScreenshot(page, { path: testInfo.outputPath('diagnostics-mobile.png') });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test('diagnostics retains the root disk trend when other measurements are unavailable', async ({ page }) => {
    await login(page);
    await seedLinuxSession(page, { diskOnlyMetrics: true });
    await page.locator('#contextDiagnosticsTab').click();
    await openDiagnosticDetails(page);
    await expect(page.locator('#sessionDiagnosticsPressureChart')).toBeVisible({ timeout: 6500 });
    await expect(page.locator('#sessionDiagnosticsDiskValue')).toHaveText('80.0%');
    await expect(page.locator('#sessionDiagnosticsPressureSection .session-chart-legend .disk')).toHaveText('Root disk');
    await expect.poll(() => page.evaluate(() => {
        const disk = window.__workspacePressureSeries?.find(item => item.key === 'disk');
        return disk?.values.filter(value => value !== null).slice(0, 2);
    })).toEqual([20, 80]);
    await expect(page.locator('#sessionDiagnosticsPressureChart')).toHaveAttribute('aria-label', /Root disk 80\.0%/);
    for (const metric of ['Cpu', 'Memory', 'Load']) {
        await expect(page.locator(`#sessionDiagnostics${metric}Metric`)).toBeHidden();
    }
    await page.locator('[data-diagnostics-view="systemd"]').click();
    await expect(page.locator('#sessionDiagnosticsSystemdServices')).toContainText('nginx.service');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('#contextWorkspaceLauncher').click();
    await expect(page.locator('#sessionDiagnosticsPressureChart')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test('resource cards keep diagnostics compact and open the matching management inventory', async ({page}, testInfo) => {
    await login(page);
    await seedLinuxSession(page, {highLoad: true});
    await page.route('**/api/server-operations/workspace-linux', route => route.fulfill({json: {mutations_enabled: true}}));
    await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsServiceSummary')).toContainText('1 failed');
    await expect(page.locator('#sessionDiagnosticsHistory')).toHaveAttribute('open');
    await expect(page.locator('#sessionDiagnosticsTechnical')).not.toHaveAttribute('open');
    await expect(page.locator('.session-resource-card')).toHaveCount(3);
    const card = page.locator('#sessionDiagnosticsServiceCard');
    await card.focus();
    const before = await page.locator('#sessionDiagnosticsMetricsUpdated').textContent();
    await expect.poll(() => page.locator('#sessionDiagnosticsMetricsUpdated').textContent(), {timeout: 6500}).not.toBe(before);
    await expect(card).toBeFocused();
    for (const width of [600, 480, 320]) {
        await page.locator('#contextWorkspace').evaluate((element, width) => {
            element.style.width = `${width}px`;
            element.style.minWidth = '0';
            element.style.maxWidth = `${width}px`;
        }, width);
        const overflow = await page.locator('.session-diagnostics-content').evaluate(element => element.scrollWidth - element.clientWidth);
        expect(overflow).toBeLessThanOrEqual(1);
        await page.locator('#contextWorkspace').screenshot({path: testInfo.outputPath(`diagnostics-cards-${width}.png`)});
    }
    for (const [kind, label] of [['Service', 'Services'], ['Container', 'Containers'], ['Process', 'Processes']]) {
        await page.locator(`#sessionDiagnostics${kind}Card`).click();
        const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
        await expect(dialog.getByRole('tab', {name: label, exact: true})).toHaveAttribute('aria-selected', 'true');
        await expect(dialog.locator('.server-management-detail h3')).toHaveText(label);
        await dialog.getByRole('button', {name: 'Close', exact: true}).click();
    }
    await openDiagnosticDetails(page);
    await expect(page.locator('#sessionDiagnosticsCpuProcesses button')).toHaveCount(0);
    await expect(page.locator('#sessionDiagnosticsMemoryProcesses button')).toHaveCount(0);
    await expect(page.locator('#sessionDiagnosticsCpuProcesses td').first()).toHaveAttribute('title', /.+/);
    await page.locator('#sessionDiagnosticsTechnical > summary').click();
    await page.locator('#sessionDiagnosticsHistory > summary').click();
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await expect(page.locator('#sessionDiagnosticsServiceCard')).toContainText('Dienste');
    await expect(page.locator('#sessionDiagnosticsProcessSummary')).toContainText('Prozesse');
    expect(await page.locator('.session-diagnostics-content').evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
    await page.locator('#contextWorkspace').screenshot({path: testInfo.outputPath('diagnostics-cards-german-320.png')});
});

test('expanded diagnostics opens one usable management dialog and returns on close', async ({page}, testInfo) => {
    await login(page);
    await seedLinuxSession(page, {highLoad: true});
    await page.route('**/api/server-operations/workspace-linux', route => route.fulfill({json: {mutations_enabled: false}}));
    await page.locator('#contextDiagnosticsTab').click();
    await page.locator('#sessionDiagnosticsExpand').click();
    await expect(page.locator('#sessionDiagnosticsPressureSection')).toBeVisible({timeout: 7000});
    await page.locator('#sessionDiagnosticsOverlay').screenshot({path: testInfo.outputPath('expanded-diagnostics.png')});
    await page.locator('#sessionServerManagement').click();
    const dialog = page.getByRole('dialog', {name: 'Server management', exact: true});
    await expect(dialog).toHaveCount(1);
    await reviewScreenshot(dialog, {path: testInfo.outputPath('management-overview.png')});
    expect(await dialog.evaluate(node => {
        const rect = node.querySelector('.modal-header').getBoundingClientRect();
        return node.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
    })).toBe(true);
    await page.evaluate(() => {
        window.ServerOperations.open('workspace-linux', 'system');
        window.ServerOperations.open('workspace-linux', 'system');
    });
    await expect(dialog).toHaveCount(1);
    await dialog.getByRole('tab', {name: 'Services', exact: true}).click();
    await expect(dialog.getByRole('tab', {name: 'Services', exact: true})).toHaveAttribute('aria-selected', 'true');
    await dialog.getByRole('button', {name: 'Close', exact: true}).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.locator('#sessionDiagnosticsExpand')).toHaveAttribute('aria-pressed', 'true');
});
