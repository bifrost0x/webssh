const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('playwright/test');
const {
    assertNoExternalRequests,
    installSshConnectTrap,
    login,
    pageEntered,
    openKeyManagement,
    panelsAtRest,
    THEMES,
    openSettings,
} = require('./helpers');
const { routeExampleData, showExampleHosts } = require('./capture-data');
const { CAPTURE_THEME, applyCaptureTheme, captureOutputPath: repositoryCaptureOutputPath } = require('./capture-output');

const DESKTOP_VIEWPORT = { width: 1920, height: 1080 };
const DESKTOP_DEVICE_SCALE_FACTOR = 4 / 3;
const DESKTOP_CAPTURE_SIZE = { width: 2560, height: 1440 };
const MOBILE_VIEWPORT = { width: 360, height: 640 };
const MOBILE_CAPTURE_SIZE = { width: 1080, height: 1920 };
const THEME_FRAMES = 25;
function captureAssetsEnabled() {
    return process.env.WEBSSH_CAPTURE_ASSETS === '1';
}

function captureOutputPath(testInfo, filename) {
    return captureAssetsEnabled()
        ? repositoryCaptureOutputPath(filename)
        : testInfo.outputPath(filename);
}

async function installCaptureNetworkGuard(page) {
    const baseUrl = new URL(process.env.PLAYWRIGHT_TEST_BASE_URL
        || `http://127.0.0.1:${process.env.WEBSSH_E2E_PORT || '4173'}`);
    page.__blockedExternalRequests = [];
    await page.route('**/*', async route => {
        const requestUrl = new URL(route.request().url());
        const isLocalHttp = ['http:', 'https:'].includes(requestUrl.protocol)
            && requestUrl.host === baseUrl.host;
        const isBrowserLocal = ['data:', 'blob:'].includes(requestUrl.protocol);
        if (isLocalHttp || isBrowserLocal) {
            await route.continue();
            return;
        }
        page.__blockedExternalRequests.push(route.request().url());
        await route.abort('blockedbyclient');
    });
}

async function assertCaptureNetworkClean(page) {
    await assertNoExternalRequests(page);
    expect(page.__blockedExternalRequests).toEqual([]);
}

function readPngSize(filePath) {
    const png = fs.readFileSync(filePath);
    return {
        width: png.readUInt32BE(16),
        height: png.readUInt32BE(20),
    };
}

async function captureDesktopStill(page, filename, testInfo) {
    if (!captureAssetsEnabled()) return;
    await applyCaptureTheme(page);
    const filePath = captureOutputPath(testInfo, filename);
    await page.screenshot({
        path: filePath,
        animations: 'disabled',
        caret: 'hide',
    });
    expect(readPngSize(filePath)).toEqual(DESKTOP_CAPTURE_SIZE);
}

async function expectCurrentCaptureTerminology(page) {
    await expect(page.getByText('New Connection', { exact: true })).toHaveCount(0);
    await expect(page.getByText('New SSH Connection', { exact: true })).toHaveCount(0);
    await expect(page.getByText('Profiles', { exact: true })).toHaveCount(0);
}

async function sanitizeSeededCatalog(page) {
    await expect.poll(() => page.evaluate(() => ({
        commands: window.CommandLibrary?.commands?.length || 0,
        commandSets: window.CommandSetManager?.commandSets?.length || 0,
        keys: window.ProfileManager?.keys?.length || 0,
        socksLoaded: window.SocksProxyManager?.loaded === true,
    }))).toMatchObject({
        commands: expect.any(Number),
        commandSets: 2,
        keys: 1,
        socksLoaded: true,
    });
    await page.evaluate(() => {
        const commandNames = {
            'e2e-command': ['Service status', 'systemctl', 'status --no-pager',
                'Review the current service state'],
            'guarded-direct-command': ['Current identity', 'whoami', '',
                'Show the active remote user'],
        };
        const commands = window.CommandLibrary.commands.map(command => {
            const replacement = commandNames[command.id];
            if (!replacement) return command;
            return {
                ...command,
                name: replacement[0],
                command: replacement[1],
                parameters: replacement[2],
                description: replacement[3],
            };
        });
        window.CommandLibrary.setCommands(commands);

        const commandSets = window.CommandSetManager.commandSets.map(commandSet => (
            commandSet.id === 'e2e-command-set'
                ? {
                    ...commandSet,
                    name: 'Baseline diagnostics',
                    description: 'Check uptime, service health, and disk capacity',
                    steps: [
                        { type: 'library', command_id: 'sys-023' },
                        {
                            type: 'library',
                            command_id: 'sys-014',
                            parameters_override: 'webssh',
                        },
                        { type: 'library', command_id: 'sys-016' },
                    ],
                    resolved_command: 'uptime && systemctl status webssh && df -h',
                    resolution_error: null,
                }
                : {
                    ...commandSet,
                    name: 'Access verification',
                    description: 'Verify the remote execution context',
                    steps: [{ type: 'library', command_id: 'user-007' }],
                    resolved_command: 'whoami',
                    resolution_error: null,
                }
        ));
        window.CommandSetManager.setCommandSets(commandSets);

        window.ProfileManager.setKeys(window.ProfileManager.keys.map(key => ({
            ...key,
            name: 'Operations Ed25519',
            uploaded_at: '2026-01-15T10:00:00.000Z',
        })));
        window.JumpHostManager.setJumpHosts(window.JumpHostManager.jumpHosts.map(host => ({
            ...host,
            name: 'Operations bastion',
            host: 'bastion.example',
            username: 'jump',
        })));
        window.SocksProxyManager.setSocksProxies(window.SocksProxyManager.socksProxies.map(proxy => ({
            ...proxy,
            name: proxy.auth_type === 'password' ? 'Operations proxy' : 'Network relay',
            host: 'proxy.example',
            username: proxy.auth_type === 'password' ? 'operator' : '',
        })));
        const profileDetails = {
            'password-review': ['Production gateway', 'gateway.example', 'ops'],
            'usable-key': ['Staging cluster', 'staging.example', 'deploy'],
            'key-jump-host': ['Database bastion', 'database.example', 'dba'],
            'post-command-set': ['Production automation', 'edge-01.example', 'ops'],
        };
        const profiles = window.ProfileManager.profiles
            .filter(profile => Object.hasOwn(profileDetails, profile.id))
            .map(profile => {
                const [name, host, username] = profileDetails[profile.id];
                return { ...profile, name, host, username };
            });
        window.ProfileManager.setProfiles(profiles);
        document.querySelector('.account-name').textContent = 'operator';
    });
}

async function seedCommandSetAnimationCatalog(page) {
    await page.evaluate(() => {
        const commandSets = window.CommandSetManager.commandSets.map(commandSet => {
            if (commandSet.id === 'e2e-command-set') {
                return {
                    ...commandSet,
                    name: 'Baseline diagnostics',
                    description: 'Check uptime, service health, and disk capacity',
                    steps: [
                        { type: 'library', command_id: 'sys-023' },
                        {
                            type: 'library',
                            command_id: 'sys-014',
                            parameters_override: 'webssh',
                        },
                    ],
                    resolved_command: 'uptime && systemctl status webssh',
                    resolution_error: null,
                };
            }
            return {
                ...commandSet,
                name: 'Access verification',
                description: 'Confirm the remote execution context',
                steps: [{ type: 'library', command_id: 'user-007' }],
                resolved_command: 'whoami',
                resolution_error: null,
            };
        });
        window.CommandSetManager.setCommandSets(commandSets);
    });
}

async function captureCssFrame(page, frameDirectory, filename) {
    if (!captureAssetsEnabled()) return;
    await applyCaptureTheme(page);
    const filePath = path.join(frameDirectory, filename);
    await page.screenshot({
        path: filePath,
        animations: 'disabled',
        caret: 'hide',
        scale: 'css',
    });
    expect(readPngSize(filePath)).toEqual(DESKTOP_VIEWPORT);
}

async function seedDemoFileManager(page) {
    await page.evaluate(() => {
        const originalEmit = window.socket.emit.bind(window.socket);
        const guardedEvents = new Set([
            'get_home_directory',
            'list_directory',
            'create_directory',
            'delete_item',
            'rename_file',
            'transfer_server_to_server',
            'preview_file',
            'open_file_for_edit',
            'save_file',
            'download_file_binary',
            'ssh_connect',
        ]);
        window.__captureFileManagerSocketEvents = [];
        window.socket.emit = function captureSafeFileManagerEmit(event, ...args) {
            const payload = args[0] || {};
            const captureIds = [
                payload.source_id,
                payload.destination_source_id,
                payload.connection_id,
            ];
            if (guardedEvents.has(event)
                    && captureIds.some(value => String(value || '').includes('capture-'))) {
                window.__captureFileManagerSocketEvents.push(event);
                return window.socket;
            }
            return originalEmit(event, ...args);
        };

        openFileManager();
        const manager = window.sftpFileManager;
        const sftpCapabilities = [
            'list', 'read', 'write', 'mkdir', 'rename', 'delete',
            'preview', 'edit', 'recursive', 'remote-transfer',
        ];
        const demoPanes = {
            left: {
                ...manager.createEmptyPaneState(),
                source: {
                    sourceId: 'sftp-session:capture-source', kind: 'sftp',
                    label: 'prod-web-01', endpoint: 'edge-01.example:22', protocol: 'SFTP',
                    capabilities: [...sftpCapabilities], ephemeral: false,
                    security: { hostKeyVerified: true },
                },
                path: '/srv/webssh/current',
                files: [
                    { name: 'config', is_dir: true, size: 0, permissions: 'drwxr-x---', modified: 1786598100 },
                    { name: 'logs', is_dir: true, size: 0, permissions: 'drwxr-x---', modified: 1786597500 },
                    { name: 'releases', is_dir: true, size: 0, permissions: 'drwxr-xr-x', modified: 1786596900 },
                    { name: 'compose.yaml', is_dir: false, size: 2841, permissions: '-rw-r-----', modified: 1786596300 },
                    { name: 'healthcheck.sh', is_dir: false, size: 912, permissions: '-rwxr-x---', modified: 1786595700 },
                    { name: 'README.md', is_dir: false, size: 4876, permissions: '-rw-r--r--', modified: 1786595100 },
                ],
                selected: new Set([3]),
                lastSelected: 3,
                hostInfo: { username: 'ops', host: 'edge-01.example', port: 22 },
                loading: false,
                loadingTimeout: null,
                error: null,
            },
            right: {
                ...manager.createEmptyPaneState(),
                source: {
                    sourceId: 'sftp-session:capture-destination', kind: 'sftp',
                    label: 'release archive', endpoint: 'archive.example:22', protocol: 'SFTP',
                    capabilities: [...sftpCapabilities], ephemeral: false,
                    security: { hostKeyVerified: true },
                },
                path: '/srv/archive/releases',
                files: [
                    { name: 'daily', is_dir: true, size: 0, permissions: 'drwxr-x---', modified: 1786598100 },
                    { name: 'monthly', is_dir: true, size: 0, permissions: 'drwxr-x---', modified: 1786597500 },
                    { name: 'release-1.0.8.tar.gz', is_dir: false, size: 18432000, permissions: '-rw-r-----', modified: 1786510500 },
                    { name: 'release-1.0.9.tar.gz', is_dir: false, size: 19660800, permissions: '-rw-r-----', modified: 1786596900 },
                    { name: 'manifest.sha256', is_dir: false, size: 2048, permissions: '-rw-r--r--', modified: 1786596900 },
                    { name: 'retention-policy.txt', is_dir: false, size: 1337, permissions: '-rw-r--r--', modified: 1786510500 },
                ],
                selected: new Set(),
                lastSelected: -1,
                hostInfo: { username: 'backup', host: 'archive.example', port: 22 },
                loading: false,
                loadingTimeout: null,
                error: null,
            },
        };

        const sources = [
            ['left', 'capture-source', 'prod-web-01', 'edge-01.example:22'],
            ['right', 'capture-destination', 'release archive', 'archive.example:22'],
        ];
        sources.forEach(([pane, sessionId, label, endpoint]) => {
            manager.workspace.openTab(pane, {
                sourceId: `sftp-session:${sessionId}`,
                kind: 'sftp',
                label,
                endpoint,
                protocol: 'SFTP',
                capabilities: [...sftpCapabilities],
                ephemeral: false,
                status: 'Connected',
                security: { hostKeyVerified: true },
            }, demoPanes[pane]);
            manager.syncPaneFromWorkspace(pane);
            manager.updatePathInput(pane, demoPanes[pane].path);
            manager.updatePaneBadge(pane);
            manager.renderPane(pane);
        });
        manager.workspace.setLayout('split');
        manager.workspace.setActivePane('left');
        manager.activePane = 'left';
        manager.closeSourceLauncher();
        manager.renderWorkspaceChrome();
        manager.buildSourceCatalog = () => [{ items: Object.values(demoPanes).map(pane => pane.source) }];

        manager.transferQueue = [
            {
                id: 'capture-transfer-complete',
                type: 's2s',
                filename: 'release-1.0.9.tar.gz',
                endpoints: { source: 'edge-01.example:22', destination: 'archive.example:22 · /srv/archive/releases' },
                status: 'complete',
                progress: 100,
            },
            {
                id: 'capture-transfer-active',
                type: 's2s',
                filename: 'release-manifest.json',
                endpoints: { source: 'edge-01.example:22', destination: 'archive.example:22 · /srv/archive/releases' },
                status: 'active',
                progress: 68,
            },
        ];
        document.getElementById('fmQueue').classList.remove('collapsed');
        manager.renderTransferQueue();
    });
}

async function assertFileManagerIsContained(page) {
    await expect.poll(async () => {
        const bounds = await page.locator('#sftpFileManager .modal-content').boundingBox();
        return bounds?.width || 0;
    }).toBeGreaterThan(1300);
    await pageEntered(page);
    const geometry = await page.locator('#sftpFileManager').evaluate(modal => {
        const bounds = selector => {
            const rect = modal.querySelector(selector).getBoundingClientRect();
            return {
                left: rect.left,
                top: rect.top,
                right: rect.right,
                bottom: rect.bottom,
                width: rect.width,
                height: rect.height,
            };
        };
        return {
            content: bounds('.modal-content'),
            leftPane: bounds('#fmLeftPane'),
            rightPane: bounds('#fmRightPane'),
            leftList: bounds('#fmLeftList'),
            rightList: bounds('#fmRightList'),
            queue: bounds('#fmQueue'),
            viewport: { width: window.innerWidth, height: window.innerHeight },
        };
    });
    expect(geometry.content.width).toBeGreaterThan(1300);
    expect(geometry.content.height).toBeGreaterThan(900);
    expect(geometry.content.left).toBeGreaterThanOrEqual(0);
    expect(geometry.content.top).toBeGreaterThanOrEqual(0);
    expect(geometry.content.right).toBeLessThanOrEqual(geometry.viewport.width);
    expect(geometry.content.bottom).toBeLessThanOrEqual(geometry.viewport.height);
    expect(geometry.leftPane.width).toBeGreaterThan(600);
    expect(geometry.rightPane.width).toBeGreaterThan(600);
    expect(geometry.leftList.height).toBeGreaterThan(400);
    expect(geometry.rightList.height).toBeGreaterThan(400);
    expect(geometry.leftPane.right).toBeLessThanOrEqual(geometry.rightPane.left);
    expect(geometry.queue.top).toBeGreaterThanOrEqual(geometry.leftPane.bottom);
    expect(geometry.queue.top).toBeGreaterThanOrEqual(geometry.rightPane.bottom);
    expect(geometry.queue.bottom).toBeLessThanOrEqual(geometry.content.bottom);
}

async function seedDemoWorkspace(page) {
    await page.evaluate(() => {
        const originalEmit = window.socket.emit.bind(window.socket);
        window.__captureWorkspaceOriginalEmit = originalEmit;
        window.socket.emit = function captureSafeEmit(event, ...args) {
            const payload = args[0];
            if (['ssh_input', 'ssh_resize'].includes(event)
                    && String(payload?.session_id || '').startsWith('capture-')) {
                return window.socket;
            }
            return originalEmit(event, ...args);
        };

        const sessions = [
            {
                session_id: 'capture-edge',
                host: 'edge-01.example',
                port: 22,
                username: 'ops',
                display_name: 'Production Edge',
                output: [
                    '\u001b[1;36mDemo session - reserved .example host\u001b[0m',
                    'ops@edge-01:~$ uptime',
                    ' 10:42:18 up 18 days,  3 users,  load average: 0.18, 0.12, 0.09',
                    'ops@edge-01:~$ systemctl --type=service --state=running',
                    'ssh.service        loaded active running  OpenSSH server',
                    'nginx.service      loaded active running  Web gateway',
                    'webssh.service     loaded active running  WebSSH workspace',
                    '',
                    'ops@edge-01:~$ free -h',
                    '               total       used       free     available',
                    'Mem:           7.8Gi      2.1Gi      3.9Gi         5.2Gi',
                    'Swap:          2.0Gi         0B      2.0Gi',
                    '',
                    'ops@edge-01:~$ df -h / /srv',
                    'Filesystem      Size  Used Avail Use% Mounted on',
                    '/dev/vda1        48G   14G   32G  31% /',
                    '/dev/vdb1       196G   62G  124G  34% /srv',
                    '',
                    'ops@edge-01:~$ systemctl is-active ssh nginx webssh',
                    '\u001b[32mactive',
                    'active',
                    'active\u001b[0m',
                    '',
                    'ops@edge-01:~$ ',
                ].join('\r\n'),
            },
            {
                session_id: 'capture-build',
                host: 'build.example',
                port: 22,
                username: 'deploy',
                display_name: 'Build Runner',
                output: [
                    '\u001b[1;35mDemo session - reserved .example host\u001b[0m',
                    'deploy@build:~$ docker compose ps',
                    'NAME           STATUS          PORTS',
                    'web            Up 3 days       0.0.0.0:443->443/tcp',
                    'worker         Up 3 days',
                    'deploy@build:~$ git status --short',
                    '\u001b[32mworking tree clean\u001b[0m',
                    '',
                    'deploy@build:~$ docker compose logs --tail 6 web',
                    'web  | GET /ready 200',
                    'web  | GET /health 200',
                    'web  | Application ready',
                    'web  | Session transport connected',
                    'web  | Background worker idle',
                    'web  | GET /ready 200',
                    '',
                    'deploy@build:~$ sha256sum release-manifest.json',
                    '4c6e4b8a0fa6bca3963b3b5e5f646d2a2ffb23332a4459dc5bdb05e685fd0bb2',
                    '',
                    'deploy@build:~$ ',
                ].join('\r\n'),
            },
            {
                session_id: 'capture-audit',
                host: 'audit.example',
                port: 2222,
                username: 'security',
                display_name: 'Audit Node',
            },
            {
                session_id: 'capture-database',
                host: 'database.example',
                port: 22,
                username: 'dba',
                display_name: 'Database Bastion',
            },
        ];

        sessions.forEach(session => SessionManager.createSession(session));
        SessionManager.setSplitLayout(2);
        sessions.slice(0, 2).forEach((session, index) => {
            SessionManager.assignSessionToPane(session.session_id, index);
        });
        SessionManager.setActivePane(0);
        window.__captureWorkspaceOutput = Object.fromEntries(
            sessions.slice(0, 2).map(session => [session.session_id, `${session.output}\r\n`]),
        );

        const notepad = document.getElementById('sessionNotepad');
        window.workspaceLayoutController.setNotesOpen(true);
        notepad.value = [
            'Release checklist',
            '',
            '- Review service status',
            '- Verify deployment health',
            '- Archive audit notes',
            '',
            'Reserved demo systems:',
            'edge-01.example',
            'build.example',
        ].join('\n');
    });
    await expect.poll(() => page.evaluate(() => {
        const sessionIds = Object.keys(window.__captureWorkspaceOutput);
        return sessionIds.length === 2 && sessionIds.every(sessionId => {
            const terminalKeys = TerminalManager.sessionTerminals[sessionId] || [];
            // A terminal in a hidden pane replays once the pane is shown.
            return terminalKeys.length > 0 && terminalKeys.every(
                terminalKey => TerminalManager.terminalReady[terminalKey] === true
                    || Boolean(TerminalManager.deferredReplayDisposers[terminalKey]),
            );
        });
    })).toBe(true);
    await page.evaluate(() => {
        Object.entries(window.__captureWorkspaceOutput).forEach(([sessionId, output]) => {
            TerminalManager.writeOutput(sessionId, output);
        });
    });
    await expect(page.locator('#terminalGrid .terminal-pane')).toHaveCount(2);
    await expect(page.locator('#terminalGrid .xterm-screen')).toHaveCount(2);
    await expect(page.locator('#sessionTabs .session-tab')).toHaveCount(4);
    await expect(page.locator('#notepadPanel')).toBeVisible();
    await expect(page.locator('#sessionNotepad')).toHaveValue(/Release checklist/);
    await expect.poll(() => page.evaluate(() => (
        TerminalManager.getTranscript('capture-edge').includes('Demo session')
    ))).toBe(true);
}

async function focusDemoWorkspace(page) {
    await page.evaluate(() => {
        SessionManager.setSplitLayout(1);
        SessionManager.setActivePane(0);
    });
    await expect(page.locator('#terminalGrid .terminal-pane')).toHaveCount(1);
    await expect(page.locator('#terminalGrid .xterm-screen')).toHaveCount(1);
    await expect(page.locator('#sessionTabs .session-tab')).toHaveCount(4);
    await expect(page.locator('#notepadPanel')).toBeVisible();
    await expect(page.locator('#sessionNotepad')).toHaveValue(/Release checklist/);
}

async function assertWorkspaceIsContained(page) {
    const geometry = await page.locator('#terminalGrid').evaluate(grid => {
        const gridRect = grid.getBoundingClientRect();
        const panes = [...grid.querySelectorAll('.terminal-pane')].map(pane => {
            const rect = pane.getBoundingClientRect();
            return {
                left: rect.left,
                top: rect.top,
                right: rect.right,
                bottom: rect.bottom,
                width: rect.width,
                height: rect.height,
            };
        });
        const overlaps = [];
        for (let first = 0; first < panes.length; first += 1) {
            for (let second = first + 1; second < panes.length; second += 1) {
                const horizontal = Math.min(panes[first].right, panes[second].right)
                    - Math.max(panes[first].left, panes[second].left);
                const vertical = Math.min(panes[first].bottom, panes[second].bottom)
                    - Math.max(panes[first].top, panes[second].top);
                if (horizontal > 1 && vertical > 1) overlaps.push([first, second]);
            }
        }
        return {
            grid: {
                left: gridRect.left,
                top: gridRect.top,
                right: gridRect.right,
                bottom: gridRect.bottom,
            },
            panes,
            overlaps,
            viewport: { width: window.innerWidth, height: window.innerHeight },
        };
    });
    expect(geometry.panes).toHaveLength(2);
    expect(geometry.overlaps).toEqual([]);
    for (const pane of geometry.panes) {
        expect(pane.width).toBeGreaterThan(600);
        expect(pane.height).toBeGreaterThan(600);
        expect(pane.left).toBeGreaterThanOrEqual(geometry.grid.left - 1);
        expect(pane.top).toBeGreaterThanOrEqual(geometry.grid.top - 1);
        expect(pane.right).toBeLessThanOrEqual(geometry.grid.right + 1);
        expect(pane.bottom).toBeLessThanOrEqual(geometry.grid.bottom + 1);
    }
    expect(geometry.grid.right).toBeLessThanOrEqual(geometry.viewport.width);
    expect(geometry.grid.bottom).toBeLessThanOrEqual(geometry.viewport.height);
}

test.use({
    viewport: DESKTOP_VIEWPORT,
    deviceScaleFactor: DESKTOP_DEVICE_SCALE_FACTOR,
});

test('captures the focused session workspace and operational context', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await seedDemoWorkspace(page);
    await focusDemoWorkspace(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('#sessionTabs')).toContainText('Production Edge');
    await expect(page.locator('#terminalGrid')).toContainText('OpenSSH server');
    await expect(page.locator('#notepadTitle')).toHaveText('Notes');
    await expect(page.locator('header.header')).not.toContainText('E2E');
    await expect(page.locator('.main-content')).not.toContainText('.local');
    await expectCurrentCaptureTerminology(page);
    await captureDesktopStill(page, 'workspace-overview.png', testInfo);

    await assertCaptureNetworkClean(page);
});

test('captures the current Quick Connect surface at Full HD scale without outbound requests', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('#manageProfilesBtn')).toContainText(
        process.env.WEBSSH_CAPTURE_EXPECT_SAVED_CONNECTIONS || 'Hosts',
    );
    await page.locator('#newTabBtn').click();
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(page.locator('#connectionModalTitle')).toHaveText(
        process.env.WEBSSH_CAPTURE_EXPECT_QUICK_CONNECT || 'Quick Connect',
    );
    await expect(page.locator('#connectionDetailsCard')).toBeVisible();
    await expect(page.locator('#recentConnectionsCard')).toBeHidden();
    await expect(page.locator('#recentConnectionsEmpty')).toBeHidden();
    await expect(page.locator('#profileSelect')).toHaveCount(0);
    await expect(page.getByText('New Connection', { exact: true })).toHaveCount(0);
    await expect(page.getByText('New SSH Connection', { exact: true })).toHaveCount(0);

    await captureDesktopStill(page, 'connection-panel.png', testInfo);
    await assertCaptureNetworkClean(page);
});

test('captures seeded command and connection option surfaces at Full HD scale', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);

    await page.locator('#commandLibraryBtn').click();
    await expect(page.locator('#commandWorkspaceModal')).toHaveClass(/show/);
    await page.locator('#commandLibraryTab').click();
    await expect(page.locator('#commandLibraryTab')).toContainText('Command Library');
    await expect(page.locator('#commandImpactFilter')).toHaveValue('recommended');
    await expect(page.locator('#commandsList')).toContainText('Search Package');
    await expect(page.locator('#commandsList')).not.toContainText('Update Package Lists');
    await expect(page.locator('#commandWorkspaceModal')).not.toContainText('E2E');
    await expectCurrentCaptureTerminology(page);
    await captureDesktopStill(page, 'commandlibrary.png', testInfo);

    await page.locator('#workspaceNavBtn').click();
    await page.locator('#newTabBtn').click();
    await page.evaluate(() => window.selectConnectionProfile('post-command-set'));
    await sanitizeSeededCatalog(page);
    await expect(page.locator('#connectionModalTitle')).toHaveText('Quick Connect');
    await expect(page.locator('#hostInput')).toHaveValue('edge-01.example');
    await expect(page.locator('#connectionCommandModeSet')).toHaveAttribute(
        'aria-pressed', 'true',
    );
    await expect(page.locator('#commandSetSelect option:checked')).toHaveText(
        'Baseline diagnostics',
    );
    await expect(page.locator('#connectionModal')).not.toContainText('E2E');
    await expectCurrentCaptureTerminology(page);
    await captureDesktopStill(page, 'connection-options.png', testInfo);

    await assertCaptureNetworkClean(page);
});

test('captures the seeded key management surface at Full HD scale', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await sanitizeSeededCatalog(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);

    await page.evaluate(() => {
        window.__captureKeyListRequests = 0;
        window.__captureKeyListResponses = 0;
        window.__captureKeyListOriginalEmit = window.socket.emit.bind(window.socket);
        window.socket.emit = function captureKeyListRequests(event, ...args) {
            if (event === 'list_keys') window.__captureKeyListRequests += 1;
            return window.__captureKeyListOriginalEmit(event, ...args);
        };
        window.__captureKeyListResponseHandler = () => {
            window.__captureKeyListResponses += 1;
        };
        window.socket.on('keys_list', window.__captureKeyListResponseHandler);
    });
    await openKeyManagement(page);
    await expect.poll(() => page.evaluate(() => ({
        loaded: window.__captureKeyListRequests > 0
            && window.__captureKeyListResponses === window.__captureKeyListRequests,
        name: window.ProfileManager.keys[0]?.name || '',
    }))).toEqual({
        loaded: true,
        name: 'E2E usable key',
    });
    await page.evaluate(() => {
        window.socket.off('keys_list', window.__captureKeyListResponseHandler);
        window.socket.emit = window.__captureKeyListOriginalEmit;
        delete window.__captureKeyListOriginalEmit;
        delete window.__captureKeyListResponseHandler;
        delete window.__captureKeyListRequests;
        delete window.__captureKeyListResponses;
    });
    await sanitizeSeededCatalog(page);
    await expect(page.locator('#keyManagementTitle')).toHaveText('Manage SSH Keys');
    await expect(page.locator('#keysList')).toContainText('Operations Ed25519');
    await expect(page.locator('#keyManagementModal')).not.toContainText('E2E');
    await expect(page.locator('#keyManagementModal')).not.toContainText('.local');
    await expect(page.locator('#keyContentInput')).toHaveValue('');
    await expectCurrentCaptureTerminology(page);
    await captureDesktopStill(page, 'keys.png', testInfo);

    await assertCaptureNetworkClean(page);
});

test('captures a populated dual-pane File Manager without remote file actions', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await seedDemoFileManager(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('#sftpFileManager')).toHaveClass(/show/);
    await expect(page.locator('#fmModalTitle')).toContainText('Files');
    await expect(page.locator('#fmLeftList .fm-file-item')).toHaveCount(7);
    await expect(page.locator('#fmRightList .fm-file-item')).toHaveCount(7);
    await expect(page.locator('#fmLeftList')).toContainText('compose.yaml');
    await expect(page.locator('#fmRightList')).toContainText('manifest.sha256');
    await expect(page.locator('#fmQueueList .fm-transfer-item')).toHaveCount(2);
    await expect(page.locator('#fmQueueList')).toContainText('release-manifest.json');
    await expect(page.locator('#sftpFileManager')).not.toContainText('E2E');
    await expect(page.locator('#sftpFileManager')).not.toContainText('.local');
    await expectCurrentCaptureTerminology(page);
    expect(await page.evaluate(() => window.__captureFileManagerSocketEvents)).toEqual([]);
    await assertFileManagerIsContained(page);
    await captureDesktopStill(page, 'sftp-workspace.png', testInfo);

    expect(await page.evaluate(() => window.__captureFileManagerSocketEvents)).toEqual([]);
    await assertCaptureNetworkClean(page);
});

test('captures Files with the host list beside one pane', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await page.evaluate(() => {
        // Files asks for the saved hosts again when it opens.
        const emit = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, ...args) => (event === 'list_profiles' ? window.socket : emit(event, ...args));
    });
    await seedDemoFileManager(page);
    await showExampleHosts(page);
    await page.evaluate(() => {
        const manager = window.sftpFileManager;
        // The host list needs the real catalog, not the one of the seed.
        delete manager.buildSourceCatalog;
        manager.qcProfiles = window.ProfileManager.profiles;
        manager.savedSmbShares = [{ id: 'capture-share', name: 'Media share', host: 'nas.home.example', share: 'media', username: 'ops' }];
        const pane = manager.workspace.getActiveTab('left');
        Object.assign(pane.source, { label: 'docker-01', endpoint: 'ops@docker-01.home.example:22', profileId: 'capture-docker-01' });
        manager.transferQueue = [];
        manager.workspace.setLayout('single');
        manager.renderWorkspaceChrome();
        manager.renderTransferQueue();
        document.getElementById('fmQueue').classList.add('collapsed');
        manager.updatePathInput('left', '/opt/stacks/webssh');
        window.dispatchEvent(new CustomEvent('profile-list-change'));
    });
    const hosts = page.locator('#shellGroups');
    if (!await hosts.isVisible()) await page.locator('#toggleHostRail').click();
    await expect(hosts).toContainText('docker-01');
    await expect(page.locator('#fmRightPane')).toBeHidden();
    await expect(page.locator('#fmLeftList')).toContainText('compose.yaml');
    await panelsAtRest(page);
    await captureDesktopStill(page, 'files-hosts.png', testInfo);
    await assertCaptureNetworkClean(page);
});

test('captures six current file preview and editing frames without remote actions', async ({ page }, testInfo) => {
    const frameDirectory = path.resolve(
        __dirname, '..', '..', '.test-run.tmp', 'file-editing-frames',
    );
    if (captureAssetsEnabled()) {
        fs.rmSync(frameDirectory, { recursive: true, force: true });
        fs.mkdirSync(frameDirectory, { recursive: true });
    }

    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await seedDemoFileManager(page);

    const initialContent = [
        '# WebSSH operations',
        '',
        'Environment: edge-01.example',
        'Owner: Platform Operations',
        '',
        '## Deployment checklist',
        '- Verify service health',
        '- Review application logs',
        '- Confirm backup completion',
        '',
    ].join('\n');
    const updatedContent = [
        '# WebSSH operations',
        '',
        'Environment: edge-01.example',
        'Owner: Platform Operations',
        '',
        '## Deployment checklist',
        '- Verify service health',
        '- Review application logs',
        '- Confirm encrypted backup completion',
        '- Record release validation',
        '',
        'Status: Ready for handoff',
        '',
    ].join('\n');

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('#sftpFileManager')).toHaveClass(/show/);
    await assertFileManagerIsContained(page);
    await captureCssFrame(page, frameDirectory, '01-dual-pane-overview.png');

    await page.evaluate(() => {
        const manager = window.sftpFileManager;
        manager.panes.left.selected = new Set([5]);
        manager.panes.left.lastSelected = 5;
        manager.renderPane('left');
    });
    const selectedReadme = page.locator('#fmLeftList .fm-file-item.selected')
        .filter({ hasText: 'README.md' });
    await expect(selectedReadme).toHaveCount(1);
    await captureCssFrame(page, frameDirectory, '02-readme-selected.png');

    await page.evaluate(content => {
        const preview = window.FilePreview;
        const filePath = '/srv/webssh/current/README.md';
        preview.currentSourceId = 'sftp-session:capture-source';
        preview.currentPath = filePath;
        preview.currentFilename = 'README.md';
        preview.currentPreviewRequestId = 'capture:preview:1';
        preview.editMode = false;
        preview.dirty = false;
        preview.showLoading();
        window.ModalManager.open(preview.modal);
        document.getElementById('previewFilename').textContent = 'README.md';
        preview.handlePreviewData({
            source_id: 'sftp-session:capture-source',
            request_id: 'capture:preview:1',
            path: filePath,
            filename: 'README.md',
            content,
            size: new TextEncoder().encode(content).length,
            is_binary: false,
            truncated: false,
            read_size: content.length,
        });
    }, initialContent);
    await expect(page.locator('#filePreviewModal')).toHaveClass(/show/);
    await expect(page.locator('#previewCode')).toContainText('edge-01.example');
    await expect(page.locator('#previewEditBtn')).toBeVisible();
    await captureCssFrame(page, frameDirectory, '03-readme-preview.png');

    await page.evaluate(content => {
        window.FilePreview.currentEditRequestId = 'capture:edit:1';
        window.FilePreview.handleEditData({
            source_id: 'sftp-session:capture-source',
            request_id: 'capture:edit:1',
            path: '/srv/webssh/current/README.md',
            content,
            encoding: 'utf-8',
            newline: 'lf',
            revision: 'demo-readme-revision',
            original_bytes: btoa(content),
        });
    }, initialContent);
    await expect(page.locator('#filePreviewModal')).toHaveClass(/editing/);
    await expect(page.locator('#fileEditor')).toBeVisible();
    await expect(page.locator('#editorContent')).toHaveValue(initialContent);

    await page.locator('#editorContent').fill(updatedContent);
    await expect(page.locator('#editorStatus')).toContainText('Unsaved');
    await captureCssFrame(page, frameDirectory, '04-content-edited.png');
    await page.locator('#editorSaveBtn').click();
    await expect(page.locator('#editorReview')).toBeVisible();
    await expect(page.locator('#editorReviewTarget')).toContainText('edge-01.example:22');
    await expect(page.locator('#editorBackupBtn')).toBeEnabled();
    await expect(page.locator('#editorReviewDiff')).toContainText('+Status: Ready for handoff');
    await captureDesktopStill(page, 'file-edit-review.png', testInfo);
    await page.locator('#editorBackBtn').click();

    await page.evaluate(content => {
        const preview = window.FilePreview;
        preview.currentPreviewRequestId = 'capture:preview:2';
        preview.exitEditMode();
        preview.handlePreviewData({
            source_id: 'sftp-session:capture-source',
            request_id: 'capture:preview:2',
            path: '/srv/webssh/current/README.md',
            filename: 'README.md',
            content,
            size: new TextEncoder().encode(content).length,
            is_binary: false,
            truncated: false,
            read_size: content.length,
        });
        window.showNotification('File saved', 'success', 5000);
    }, updatedContent);
    await expect(page.locator('#filePreviewModal')).not.toHaveClass(/editing/);
    await expect(page.locator('#previewCode')).toContainText('Ready for handoff');
    await expect(page.locator('.notification-success')).toContainText('File saved');
    await captureCssFrame(page, frameDirectory, '05-saved-preview.png');

    await page.evaluate(() => {
        window.FilePreview.close();
        const manager = window.sftpFileManager;
        const readme = manager.panes.left.files.find(file => file.name === 'README.md');
        readme.size = 5234;
        manager.renderPane('left');
        manager.transferQueue = manager.transferQueue.map(transfer => ({
            ...transfer,
            status: 'complete',
            progress: 100,
        }));
        manager.renderTransferQueue();
        window.showNotification('Transfer complete', 'success', 5000);
    });
    await expect(page.locator('#filePreviewModal')).not.toHaveClass(/show/);
    await expect(page.locator('#sftpFileManager')).toHaveClass(/show/);
    await expect(page.locator('#fmQueueList .fm-transfer-item.complete')).toHaveCount(2);
    await expect(page.getByText('Transfer complete', { exact: true })).toBeVisible();
    await assertFileManagerIsContained(page);
    await captureCssFrame(page, frameDirectory, '06-transfer-complete.png');

    await expect(page.locator('#sftpFileManager')).not.toContainText('E2E');
    await expect(page.locator('#sftpFileManager')).not.toContainText('.local');
    await expect(page.locator('#filePreviewModal')).not.toContainText('E2E');
    await expect(page.locator('#filePreviewModal')).not.toContainText('.local');
    await expectCurrentCaptureTerminology(page);
    expect(await page.evaluate(() => window.__captureFileManagerSocketEvents)).toEqual([]);
    if (captureAssetsEnabled()) {
        expect(fs.readdirSync(frameDirectory).filter(name => name.endsWith('.png'))).toHaveLength(6);
    }
    await assertCaptureNetworkClean(page);
});

test('captures six current Command Sets animation frames without remote actions', async ({ page }, testInfo) => {
    const frameDirectory = path.resolve(
        __dirname, '..', '..', '.test-run.tmp', 'command-sets-frames',
    );
    if (captureAssetsEnabled()) {
        fs.rmSync(frameDirectory, { recursive: true, force: true });
        fs.mkdirSync(frameDirectory, { recursive: true });
    }

    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await seedCommandSetAnimationCatalog(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('header.header')).not.toContainText('E2E');
    await expect(page.locator('.main-content')).not.toContainText('E2E');
    await expect(page.locator('header.header')).not.toContainText('.local');
    await expect(page.locator('.main-content')).not.toContainText('.local');
    await captureCssFrame(page, frameDirectory, '01-saved-connections.png');

    await page.locator('#commandLibraryBtn').click();
    await page.locator('#commandSetsTab').click();
    await expect(page.locator('#commandWorkspaceModal')).toHaveClass(/show/);
    await expect(page.locator('#commandSetManagementList')).toContainText('Baseline diagnostics');
    await expect(page.locator('#commandSetManagementList')).toContainText('Access verification');
    await captureCssFrame(page, frameDirectory, '02-command-sets.png');

    const baselineSet = page.locator('#commandSetManagementList .command-set-management-item')
        .filter({ hasText: 'Baseline diagnostics' });
    await baselineSet.locator('.command-set-action-menu > summary').click();
    await baselineSet.locator('[data-command-set-action="edit"]').click();
    await expect(page.locator('#commandSetEditorView')).toBeVisible();
    await expect(page.locator('#commandSetNameInput')).toHaveValue('Baseline diagnostics');
    await expect(page.locator('#commandSetSteps .command-set-step')).toHaveCount(2);
    await expect(page.locator('#commandSetSteps')).toContainText('1. System Uptime');
    await expect(page.locator('#commandSetSteps')).toContainText('2. Service Status');
    await captureCssFrame(page, frameDirectory, '03-baseline-editor.png');
    await captureDesktopStill(page, 'command-set-builder.png', testInfo);

    await page.locator('#commandSetSearchInput').fill('Disk Usage');
    await expect(page.locator('#commandSetLibraryResults')).toContainText('Disk Usage');
    await captureCssFrame(page, frameDirectory, '04-disk-command-filter.png');

    await page.locator('#commandSetLibraryResults .command-set-library-item')
        .filter({ hasText: 'Disk Usage' }).first().click();
    await expect(page.locator('#commandSetSteps .command-set-step')).toHaveCount(3);
    await expect(page.locator('#commandSetSteps')).toContainText('3. Disk Usage');
    await page.evaluate(() => {
        const updated = window.CommandSetManager.commandSets.map(commandSet => (
            commandSet.id === 'e2e-command-set'
                ? {
                    ...commandSet,
                    steps: window.CommandSetManager.draftSteps.map(step => ({ ...step })),
                    resolved_command: 'uptime && systemctl status webssh && df -h',
                }
                : commandSet
        ));
        window.CommandSetManager.setCommandSets(updated);
    });
    await captureCssFrame(page, frameDirectory, '05-three-step-order.png');

    await page.locator('#workspaceNavBtn').click();
    await page.locator('#newTabBtn').click();
    await page.evaluate(() => window.selectConnectionProfile('post-command-set'));
    await sanitizeSeededCatalog(page);
    await expect(page.locator('#connectionModalTitle')).toHaveText('Quick Connect');
    await expect(page.locator('#connectionCommandModeSet')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#commandSetSelect option:checked')).toHaveText('Baseline diagnostics');
    await expect(page.locator('#connectionCommandPreview')).toContainText('uptime');
    await expect(page.locator('#connectionModal')).not.toContainText('E2E');
    await expect(page.locator('#connectionModal')).not.toContainText('.local');
    await expectCurrentCaptureTerminology(page);
    await captureCssFrame(page, frameDirectory, '06-connection-assignment.png');

    if (captureAssetsEnabled()) {
        expect(fs.readdirSync(frameDirectory).filter(name => name.endsWith('.png'))).toHaveLength(6);
    }
    await assertCaptureNetworkClean(page);
});

test('captures a contained multi-session workspace and the current theme menu', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await seedDemoWorkspace(page);

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('#sessionTabs')).toContainText('Production Edge');
    await expect(page.locator('#sessionTabs')).toContainText('Build Runner');
    await expect(page.locator('#sessionTabs')).toContainText('Audit Node');
    await expect(page.locator('#sessionTabs')).toContainText('Database Bastion');
    await expect(page.locator('#notepadTitle')).toHaveText('Notes');
    await expect(page.locator('#sessionNotepad')).toHaveValue(/edge-01\.example/);
    await expect(page.locator('header.header')).not.toContainText('E2E');
    await expect(page.locator('.main-content')).not.toContainText('E2E');
    await expect(page.locator('header.header')).not.toContainText('.local');
    await expect(page.locator('.main-content')).not.toContainText('.local');
    await expectCurrentCaptureTerminology(page);
    await assertWorkspaceIsContained(page);
    await captureDesktopStill(page, 'multi-session.png', testInfo);

    await page.locator('#accountBtnHeader').click();
    await page.locator('#accountSettingsBtn').click();
    await expect(page).toHaveURL(/\/settings#preferences$/);
    await expect(page.locator('#settingsThemeSelect option')).toHaveCount(THEMES.length);
    await expect(page.locator('#settingsThemeSelect option[value="werkbank"]')).toHaveText('Werkbank / Sand');
    await expect(page.locator('#settingsThemeSelect')).toContainText('Obsidian');
    const themeBounds = await page.locator('.settings-center-main').boundingBox();
    expect(themeBounds).not.toBeNull();
    expect(themeBounds.x).toBeGreaterThanOrEqual(0);
    expect(themeBounds.y).toBeGreaterThanOrEqual(0);
    expect(themeBounds.x + themeBounds.width).toBeLessThanOrEqual(DESKTOP_VIEWPORT.width);
    expect(themeBounds.y + themeBounds.height).toBeLessThanOrEqual(DESKTOP_VIEWPORT.height);
    // Preferences may be taller than the viewport; the bounded main surface
    // must scroll to its final control without clipping it.
    await page.locator('#disconnectSessionActionSelect').scrollIntoViewIfNeeded();
    await expect(page.locator('#disconnectSessionActionSelect')).toBeInViewport();
    await page.locator('#settingsThemeSelect').scrollIntoViewIfNeeded();
    await captureDesktopStill(page, 'themes.png', testInfo);

    await assertCaptureNetworkClean(page);
});

test('captures the current Security Center assurance overview', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await page.goto('/security');

    expect(page.viewportSize()).toEqual(DESKTOP_VIEWPORT);
    await expect(page.locator('#securityAssuranceOverview')).toBeVisible();
    await expect(page.locator('#securityAssuranceTitle')).toHaveText(
        'How security changes are confirmed',
    );
    await expect(page.locator('#securityCurrentMethod')).toContainText('WebSSH password');

    await openSettings(page, 'factors');
    await expect(page.locator('#passkeyAddBtn')).toBeVisible();
    await expect(page.locator('#totpAddBtn')).toBeVisible();

    await openSettings(page, 'recovery');
    await expect(page.locator('#recoveryGenerateBtn')).toBeVisible();

    await page.locator('[data-account-section="security-overview"]').click();
    await expect(page.locator('#githubIdentityStatus')).toContainText('Connected as');
    await page.evaluate(() => {
        document.querySelector('.settings-context-card strong').textContent = 'operator';
        document.querySelector('.settings-context-avatar').textContent = 'O';
        document.getElementById('githubIdentityStatus').textContent = 'Connected as operations-demo';
    });
    expect(await page.locator('body').innerText()).not.toMatch(/e2e[_-]/i);
    await expect(page.locator('.settings-center-main')).not.toContainText('E2E');
    await captureDesktopStill(page, 'security-center.png', testInfo);

    await assertCaptureNetworkClean(page);
});

test('captures the theme editor with a copy of a built-in theme', async ({ page }, testInfo) => {
    await installCaptureNetworkGuard(page);
    await login(page);
    await page.goto('/settings#preferences');
    const select = page.locator('#settingsThemeSelect');
    // The amber accent of the copy suits the warm scene of this theme.
    await select.selectOption('solar');
    await expect(select).toBeEnabled();
    await page.locator('#themeCopy').click();
    await page.locator('#themeEditorName').fill('Amber lodge');
    for (const [name, value] of Object.entries({ accent: '#f0a848', term_background: '#14100a', term_foreground: '#f3e6d0', term_cursor: '#f0a848' })) {
        await page.locator(`#themeEditor [data-color="${name}"]`).fill(value);
    }
    await expect(page.locator('#themeEditorIssue')).toBeHidden();
    await expect(page.locator('#themeEditorSave')).toBeEnabled();
    await page.evaluate(() => {
        document.querySelector('.settings-context-card strong').textContent = 'operator';
        document.querySelector('.settings-context-avatar').textContent = 'O';
        document.activeElement.blur();
        document.querySelector('.settings-center-main').scrollTop = 0;
    });
    expect(await page.locator('body').innerText()).not.toMatch(/e2e[_-]/i);
    if (captureAssetsEnabled()) {
        // Not captureDesktopStill: the picture shows the colours of the copy.
        await page.evaluate(() => document.fonts.ready);
        await page.waitForTimeout(700);
        const filePath = captureOutputPath(testInfo, 'theme-editor.png');
        await page.screenshot({ path: filePath, animations: 'disabled', caret: 'hide' });
        expect(readPngSize(filePath)).toEqual(DESKTOP_CAPTURE_SIZE);
    }
    await page.locator('#themeEditorCancel').click();
    await select.selectOption('glass');
    await expect(select).toBeEnabled();
    await assertCaptureNetworkClean(page);
});

test.describe('mobile product capture', () => {
    test.use({
        viewport: MOBILE_VIEWPORT,
        deviceScaleFactor: 3,
    });

    test('captures the current Hosts start surface without overflow', async ({ page }, testInfo) => {
        await installCaptureNetworkGuard(page);
        await login(page);
        await installSshConnectTrap(page);
        await sanitizeSeededCatalog(page);
        await seedDemoWorkspace(page);
        await focusDemoWorkspace(page);
        await page.evaluate(() => window.workspaceLayoutController.setNotesOpen(false));
        await page.evaluate(() => TerminalManager.writeOutput('capture-edge', [
            '\u001b[2J\u001b[HDemo: edge-01.example',
            'ops@edge-01:~$ uptime -p',
            'up 18 days, 4 hours',
            '',
            'ops@edge-01:~$ systemctl \\',
            '  is-active ssh nginx',
            '\u001b[32mactive',
            'active\u001b[0m',
            '',
            'OpenSSH server: ready',
            'Web gateway: healthy',
            '',
            'ops@edge-01:~$ ',
        ].join('\r\n')));

        expect(page.viewportSize()).toEqual(MOBILE_VIEWPORT);
        await expect(page.locator('#sessionTabs')).toContainText('Production Edge');
        await expect(page.locator('#terminalGrid')).toContainText('OpenSSH server');
        await expect(page.locator('#notepadPanel')).toBeHidden();
        await expect(page.locator('.main-content')).not.toContainText('E2E');
        await expect(page.locator('.main-content')).not.toContainText('.local');
        await expectCurrentCaptureTerminology(page);

        const layout = await page.evaluate(() => ({
            viewportWidth: window.innerWidth,
            documentWidth: document.documentElement.scrollWidth,
            bodyWidth: document.body.scrollWidth,
        }));
        expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
        expect(layout.bodyWidth).toBeLessThanOrEqual(layout.viewportWidth);

        if (captureAssetsEnabled()) {
            await applyCaptureTheme(page);
            const filePath = captureOutputPath(testInfo, 'mobile-workspace.png');
            await page.screenshot({
                path: filePath,
                animations: 'disabled',
                caret: 'hide',
            });
            expect(readPngSize(filePath)).toEqual(MOBILE_CAPTURE_SIZE);
        }
        await assertCaptureNetworkClean(page);
    });
});


test('captures the dashboard and every supported theme', async ({page}, info) => {
    await installCaptureNetworkGuard(page);
    await routeExampleData(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await showExampleHosts(page);
    await page.locator('#overviewNavBtn').click();
    await expect(page.locator('#overviewHostList .od-host').first()).toBeVisible();
    await page.evaluate(()=>{document.querySelector('#connectionOverview').dataset.username='operator';window.dispatchEvent(new Event('languageChanged'));});
    await expect(page.locator('#overviewTitle')).toContainText('operator');
    await expect(page.locator('#connectionOverview')).toHaveAttribute('data-settled', /.*/);
    // The answer is part of the example data; no host is contacted.
    await page.locator('.od-kpi-action').click();
    await expect(page.locator('.od-kpis')).toContainText('8 / 8');
    // The click may have scrolled the page; the pictures show it from the top.
    await page.evaluate(() => {
        for (let element = document.querySelector('.od-hero'); element; element = element.parentElement) element.scrollTop = 0;
    });
    await expect(page.locator('#overviewTitle')).toBeInViewport();
    if (captureAssetsEnabled()) {
        test.setTimeout(600_000);
        fs.rmSync('.test-run.tmp/theme-frames', {recursive: true, force: true});
        await page.clock.install();
        await page.clock.pauseAt(Date.now() + 1000);
        // The scene compares times: let the new clock pass the last real frame.
        await page.clock.runFor(10_000);
    }
    // The tour starts with the theme the other captures show.
    for (const [index, theme] of [CAPTURE_THEME, ...THEMES.filter(item => item !== CAPTURE_THEME)].entries()) {
        await page.evaluate(t => { ThemePreference.store(t); document.body.dataset.theme=t; }, theme);
        await expect(page.locator('body')).toHaveAttribute('data-theme', theme);
        if (captureAssetsEnabled()) {
            await page.waitForTimeout(700);
            const directory=path.resolve('.test-run.tmp/theme-frames');fs.mkdirSync(directory,{recursive:true});
            // The page clock advances by one frame at a time, so a slow
            // screenshot does not make the scene jump.
            for (let frame = 0; frame < THEME_FRAMES; frame += 1) {
                await page.clock.runFor(80);
                await page.screenshot({path:path.join(directory, `${String(index).padStart(2,'0')}-${theme}-${String(frame).padStart(2,'0')}.png`)});
            }
        }
        expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBe(true);
    }
    await page.evaluate(t=>{ThemePreference.store(t);document.body.dataset.theme=t;}, CAPTURE_THEME);
    if (captureAssetsEnabled()) {
        await page.waitForTimeout(700);
        await page.clock.runFor(1000);
    }
    await captureDesktopStill(page,'dashboard.png',info);
    await assertCaptureNetworkClean(page);
});

test('captures the city map with a chosen server', async ({page}, info) => {
    await installCaptureNetworkGuard(page);
    await routeExampleData(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await showExampleHosts(page);
    await page.locator('#overviewNavBtn').click();
    const map = page.locator('#odTopology');
    await expect(map).toHaveAttribute('data-mode', 'city');
    await page.locator('.od-kpi-action').click();
    await expect(page.locator('.od-kpis')).toContainText('8 / 8');
    await page.locator('.od-city-house').filter({has: page.locator('title', {hasText: /^photos$/})}).click();
    await expect(page.locator('#odCityInfo')).toContainText('pve · Container 101');
    await page.locator('#odBoard .od-panel').filter({has: map}).evaluate(panel => panel.scrollIntoView({block: 'center'}));
    // No control under the pointer is highlighted.
    await page.mouse.move(2, 2);
    await pageEntered(page);
    await captureDesktopStill(page, 'city-map.png', info);
    await assertCaptureNetworkClean(page);
});

test('captures the Hosts and Automation pages with a chosen entry', async ({page}, info) => {
    await installCaptureNetworkGuard(page);
    await routeExampleData(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await showExampleHosts(page);
    await page.locator('#manageProfilesBtn').click();
    await page.locator('#profileManagementList .profile-inspect-button').filter({hasText: 'docker-01'}).first().click();
    const host = page.locator('#profileDetailView');
    await expect(host.locator('h2')).toHaveText('docker-01');
    await expect(page.locator('#profileManagementList')).toContainText('Operations bastion');
    await expect(host).toContainText('Compose files are in /opt/stacks.');
    await pageEntered(page);
    await captureDesktopStill(page, 'hosts.png', info);

    await page.locator('#automationNavBtn').click();
    await page.locator('#runbookList button').filter({hasText: 'Update Debian hosts'}).click();
    const workflow = page.locator('#workflowDetail');
    await expect(workflow).toContainText('Install upgrades');
    await expect(workflow).toContainText('media');
    await pageEntered(page);
    await captureDesktopStill(page, 'automation.png', info);
    await assertCaptureNetworkClean(page);
});

test('captures dashboard arrangement and host discovery', async ({page}, info) => {
    await installCaptureNetworkGuard(page);
    await routeExampleData(page);
    await login(page);
    await installSshConnectTrap(page);
    await sanitizeSeededCatalog(page);
    await showExampleHosts(page);
    await page.evaluate(t=>{ThemePreference.store(t);document.body.dataset.theme=t;}, CAPTURE_THEME);
    await page.locator('#overviewNavBtn').click();
    await expect(page.locator('#overviewHostList .od-host').first()).toBeVisible();
    await page.evaluate(()=>{document.querySelector('#connectionOverview').dataset.username='operator';window.dispatchEvent(new Event('languageChanged'));});
    await expect(page.locator('#connectionOverview')).toHaveAttribute('data-settled', /.*/);
    await page.locator('#overviewCustomize').click();
    await expect(page.locator('#odEditBar')).toBeVisible();
    if (captureAssetsEnabled()) await page.waitForTimeout(400);
    await captureDesktopStill(page, 'dashboard-customize.png', info);
    await page.locator('#odLayoutDone').click();

    // Discovery results are stubbed: captures never scan a network.
    const found = [
        {address: '192.168.10.11', port: 22, name: 'pve.home.arpa', software: 'OpenSSH 9.2p1', comment: 'Debian-2+deb12u3', platform: 'debian', known: true},
        {address: '192.168.10.24', port: 22, name: 'nas.home.arpa', software: 'OpenSSH 9.6p1', comment: 'Ubuntu-3ubuntu13.5', platform: 'ubuntu', known: false},
        {address: '192.168.10.31', port: 22, name: 'pi-hole.home.arpa', software: 'OpenSSH 9.2p1', comment: 'Raspbian-2+deb12u3', platform: 'raspberrypi', known: false},
        {address: '192.168.10.40', port: 2222, name: null, software: 'dropbear 2022.83', comment: '', platform: null, known: false},
    ];
    await page.route('**/api/discovery/scans**', route => route.fulfill({status: route.request().method() === 'POST' ? 202 : 200,
        json: {id: 'capture', network: '192.168.10.0/24', state: 'done', total: 254, checked: 254, blocked: 0, found}}));
    await page.locator('#odBoard [data-panel="hosts"] .od-panel-head [data-host-discovery]').click();
    await page.locator('#hostDiscoveryNetwork').fill('192.168.10.0/24');
    await page.locator('#hostDiscoveryPorts').fill('22, 2222');
    await page.locator('#hostDiscoveryStart').click();
    await expect(page.locator('#hostDiscoveryResults > li')).toHaveCount(4);
    if (captureAssetsEnabled()) await page.waitForTimeout(400);
    await captureDesktopStill(page, 'host-discovery.png', info);
    await assertCaptureNetworkClean(page);
});
