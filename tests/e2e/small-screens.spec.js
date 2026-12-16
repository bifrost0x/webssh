const {test, expect} = require('playwright/test');
const {login, csrfToken, openSessionTools, pageEntered, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

const GUESTS = [
    {vmid: 101, name: 'vault', status: 'running', type: 'lxc'},
    {vmid: 110, name: 'paperless', status: 'stopped', type: 'lxc'},
];

async function seedHosts(page) {
    await page.evaluate(guests => {
        const host = (id, name, group, values = {}) => ({id, name, group, host: `${id}.example`, port: 22, username: 'ops',
            auth_type: 'password', sort_order: 0, favorite: false, ...values});
        ProfileManager.setProfiles([
            host('docker', 'Docker', 'Cloud'),
            host('pve', 'Proxmox', 'Home', {username: 'root', favorite: true, detected_platform: 'proxmox', guests: {items: guests, checked_at: 1797000000}}),
            host('nas', 'NAS', ''),
        ]);
    }, GUESTS);
}

async function seedSessions(page) {
    await page.evaluate(() => {
        window.__cancelled = [];
        window.addEventListener('ssh-connection-cancel-requested', event => window.__cancelled.push(event.detail.requestId), true);
        socket.emit = () => socket;
        for (const [id, text] of [['one', 'uptime on one'], ['two', 'uptime on two']]) {
            SessionManager.createSession({session_id: id, host: `${id}.example`, username: 'ops', port: 22, display_name: `Session ${id}`});
            TerminalManager.writeOutput(id, `${text}\r\n`);
        }
        SessionManager.assignSessionToPane('one', 0);
        SessionManager.switchSession('one');
        primaryWorkspaceController.showWorkspaces();
    });
}

const overflow = page => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
const dock = (page, view) => page.locator(`#mobileAppDock [data-mobile-view="${view}"]`);

test.describe('phone', () => {
    test.use({viewport: {width: 390, height: 844}, hasTouch: true, isMobile: true});

    test('the hosts are the first page and each has a page of its own', async ({page}) => {
        await login(page, 'e2e_admin', {workspace: false, startPage: true});
        await seedHosts(page);
        await expect(page.locator('#compactTitle')).toHaveText('Hosts');
        await expect(dock(page, 'hosts')).toHaveAttribute('aria-current', 'page');
        expect(await page.locator('.compact-section h2').allInnerTexts()).toEqual(['Favorites', 'Cloud', 'Ungrouped']);

        await page.getByRole('button', {name: 'Details of Proxmox'}).tap();
        const host = page.locator('#compactHost');
        await expect(host.locator('h2').first()).toHaveText('Proxmox');
        await expect(host.locator('.compact-guest')).toHaveCount(2);
        await host.getByRole('button', {name: 'Edit Proxmox'}).tap();
        await expect(page.locator('#profileEditorName')).toHaveValue('Proxmox');
        // Leaving the editor leads back to where it was opened.
        await page.locator('#cancelProfileEditorBtn').tap();
        await expect(host.locator('h2').first()).toHaveText('Proxmox');
        await page.locator('#compactHostBack').tap();
        await expect(page.locator('#compactHosts')).toBeVisible();
        expect(await overflow(page)).toBe(0);
    });

    test('Files of a host without a session asks for the sign-in of that host', async ({page}) => {
        await login(page, 'e2e_admin', {workspace: false, startPage: true});
        await seedHosts(page);
        // The host list of Files is still loading and must not be needed.
        await page.evaluate(() => {
            const emit = socket.emit;
            socket.emit = function (event, ...rest) { return event === 'list_profiles' ? socket : emit.call(this, event, ...rest); };
        });
        await page.getByRole('button', {name: 'Details of Docker'}).tap();
        await page.locator('#compactHost').getByRole('button', {name: 'Files Docker'}).tap();
        await expect(page.locator('#connectionModal')).toBeVisible();
        await expect(page.locator('#connectionModal')).toContainText('ops@docker.example');
    });

    test('the hosts are listed with the classic Overview as well', async ({page}) => {
        const layout = async value => {
            const response = await page.request.post('/api/account/preferences', {data: {overview_layout: value}, headers: {'X-CSRFToken': await csrfToken(page)}});
            expect(response.ok()).toBe(true);
        };
        await login(page, 'e2e_admin', {workspace: false, startPage: true});
        await layout('classic');
        try {
            await page.reload();
            await expect(page.locator('#compactHosts .compact-row').first()).toBeVisible();
        } finally { await layout('dashboard'); }
    });

    test('sessions show their last lines and a swipe switches the terminal', async ({page}) => {
        await login(page);
        await seedSessions(page);
        await expect(page.locator('#mobileSessionSummary')).toContainText('Session one');
        await expect(page.locator('#mobileAppDock')).toBeHidden();
        const swipe = distance => page.locator('#terminalsContainer').evaluate((element, x) => {
            const event = (type, clientX) => element.dispatchEvent(new PointerEvent(type,
                {bubbles: true, isPrimary: true, pointerId: 7, pointerType: 'touch', clientX, clientY: 300}));
            event('pointerdown', 200);
            event('pointerup', 200 + x);
        }, distance);
        await swipe(-120);
        await expect(page.locator('#mobileSessionSummary')).toContainText('Session two');
        await swipe(120);
        await expect(page.locator('#mobileSessionSummary')).toContainText('Session one');

        await page.locator('#mobileSessionSummary').tap();
        const cards = page.locator('.compact-session');
        await expect(cards).toHaveCount(2);
        await expect(cards.nth(1)).toContainText('uptime on two');
        await cards.nth(1).locator('.compact-session-open').tap();
        await expect(page.locator('#mobileSessionSummary')).toContainText('Session two');
    });

    test('a swipe over a session card closes nothing', async ({page}) => {
        await login(page);
        await seedSessions(page);
        await page.locator('#mobileSessionSummary').tap();
        const cards = page.locator('.compact-session');
        const box = await cards.nth(1).boundingBox();
        const touch = await page.context().newCDPSession(page);
        const move = (type, x) => touch.send('Input.dispatchTouchEvent', {type, touchPoints: type === 'touchEnd' ? [] : [{x, y: box.y + 80}]});
        await move('touchStart', 300);
        for (let x = 280; x >= 160; x -= 20) await move('touchMove', x);
        await move('touchEnd');
        // The next tap is handled after the swipe.
        await cards.nth(0).locator('.compact-session-open').tap();
        await expect(page.locator('#mobileSessionSummary')).toContainText('Session one');
        expect(await page.evaluate(() => Object.keys(SessionManager.sessions))).toEqual(['one', 'two']);
    });

    test('a running connection attempt can be cancelled', async ({page}) => {
        await login(page);
        await seedSessions(page);
        await page.evaluate(() => SessionManager.createPendingConnection('request-1', 'nas.example', 'ops', 22, 'NAS'));
        await expect(page.locator('#mobileSessionSummary')).toHaveAttribute('data-state', 'connecting');
        await page.locator('#mobileSessionSummary').tap();
        await page.getByRole('button', {name: /^Cancel connection.*: NAS$/}).tap();
        expect(await page.evaluate(() => window.__cancelled)).toEqual(['request-1']);
    });

    test('the session tools are a sheet with a handle', async ({page}) => {
        await page.emulateMedia({reducedMotion: 'reduce'});
        await login(page);
        await seedSessions(page);
        await openSessionTools(page);
        const sheet = page.locator('#contextWorkspace');
        const height = async () => Math.round((await sheet.boundingBox()).height);
        const normal = await height();
        expect(normal).toBeLessThan(844 * 0.7);
        await page.locator('#contextSheetHandle').tap();
        await expect.poll(height).toBeGreaterThan(normal);
        await page.locator('#contextSheetHandle').press('Enter');
        await expect.poll(height).toBe(normal);
        await page.locator('#contextWorkspaceClose').tap();
        await expect(sheet).toBeHidden();
    });

    test('every page fits a small phone in every language', async ({page}) => {
        await page.setViewportSize({width: 320, height: 600});
        await login(page, 'e2e_admin', {workspace: false, startPage: true});
        await seedHosts(page);
        for (const language of ['en', 'de', 'es', 'fr', 'vi', 'zh']) {
            await page.evaluate(value => i18n.setLanguage(value), language);
            for (const view of ['hosts', 'sessions', 'more']) {
                await dock(page, view).tap();
                expect(await overflow(page), `${language} ${view}`).toBe(0);
                const cut = await page.locator('#mobileAppDock button > span:nth-child(2)')
                    .evaluateAll(labels => labels.filter(label => label.scrollWidth > label.clientWidth + 1).map(label => label.textContent));
                expect(cut, language).toEqual([]);
            }
        }
    });
});

test.describe('tablet', () => {
    test.use({viewport: {width: 1180, height: 820}, hasTouch: true, isMobile: true});

    test('the list stands beside the terminal, can be hidden, and layouts stay reachable', async ({page}) => {
        await login(page);
        await seedSessions(page);
        await dock(page, 'sessions').tap();
        await expect(page.locator('.compact-session')).toHaveCount(2);
        const terminal = page.locator('#terminalsContainer');
        const besideList = (await terminal.boundingBox()).width;
        await page.getByRole('button', {name: 'Hide the list'}).tap();
        await expect(page.locator('#compactColumn')).toBeHidden();
        await expect.poll(async () => (await terminal.boundingBox()).width).toBeGreaterThan(besideList + 300);
        await page.getByRole('button', {name: 'Show the list'}).tap();
        await expect(page.locator('#compactColumn')).toBeVisible();

        await page.locator('#compactSessionMenuBtn').tap();
        await expect(page.locator('[data-compact-layout="1"]')).toHaveAttribute('aria-pressed', 'true');
        await page.locator('[data-compact-layout="2"]').tap();
        await expect(page.locator('#compactSessionMenu')).toBeHidden();
        await expect(page.locator('#paneAssignmentModal, .terminal-grid.split-2').first()).toBeVisible();
    });
});

test('the session menu closes when the window becomes wide', async ({page}) => {
    await page.setViewportSize({width: 900, height: 900});
    await login(page);
    await seedSessions(page);
    for (const width of [1280, 1600]) {
        await page.setViewportSize({width: 900, height: 900});
        await page.locator('#compactSessionMenuBtn').click();
        await expect(page.locator('#compactSessionMenu')).toBeVisible();
        await page.setViewportSize({width, height: 900});
        await expect(page.locator('#compactSessionMenu')).toBeHidden();
    }
});

for (const [width, height] of [[1400, 900], [1280, 720], [1024, 700]]) {
    test(`a laptop window of ${width}x${height} leaves the room to the terminal`, async ({page}) => {
        await page.setViewportSize({width, height});
        await login(page);
        await seedSessions(page);
        await pageEntered(page);
        await expect(page.locator('html')).toHaveAttribute('data-form', 'laptop');
        const grid = await page.locator('#terminalsContainer').boundingBox();
        expect(grid.y).toBeLessThanOrEqual(48);
        expect(grid.y + grid.height).toBeGreaterThanOrEqual(height - 2);
        // Nothing sticks out of the narrow navigation.
        const rail = (await page.locator('.header-content').boundingBox()).width;
        expect(await page.locator('.header-content *').evaluateAll((items, edge) => items
            .filter(item => !item.closest('.account-dropdown-header') && item.offsetWidth > 1)
            .filter(item => { const box = item.getBoundingClientRect(); return box.left < 0 || box.right > edge; })
            .map(item => item.id || item.className), rail)).toEqual([]);
        // Navigation, tabs and tools stay apart and can all be clicked.
        for (const selector of ['#overviewNavBtn', '#fileTransferBtn', '#shellSearchBtn', '#accountBtnHeader', '#tab-one', '#newTabBtn',
            '#contextFilesTab', '#contextNotesTab', '#workspaceStatusTransfers', '#workspaceLayoutPicker > summary']) {
            expect(await page.locator(selector).evaluate(element => {
                const box = element.getBoundingClientRect();
                const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
                return element.contains(hit);
            }), selector).toBe(true);
        }
        expect(await overflow(page)).toBe(0);
    });
}

test.describe('little room', () => {
    test.use({viewport: {width: 844, height: 390}, hasTouch: true, isMobile: true});

    test('a phone on its side still shows commands below the topics', async ({page}) => {
        await login(page);
        await seedSessions(page);
        await page.locator('#compactCommands').tap();
        const insert = page.locator('.session-command-results .session-command-item').first();
        await expect(insert).toBeInViewport({ratio: 0.3});
        const topics = await page.locator('.session-command-topics').boundingBox();
        expect(topics.height).toBeLessThanOrEqual(50);
    });

    test('the file manager header fits beside the column of an upright tablet', async ({page}) => {
        await page.setViewportSize({width: 768, height: 1024});
        await login(page);
        await page.evaluate(() => document.getElementById('fileTransferBtn').click());
        await pageEntered(page);
        // The actions of a side, the permissions help among them, show once it has files.
        await page.evaluate(() => {
            const manager = window.sftpFileManager;
            Object.assign(manager.panes.left, manager.createEmptyPaneState(), {
                source: {sourceId: 'sftp-session:tablet', kind: 'sftp', label: 'Tablet', capabilities: ['list', 'mkdir', 'rename'], access: {}},
                path: '/', files: [{name: 'notes.txt', is_dir: false, mode: 33152, size: 3}],
            });
            manager.renderPane('left');
            manager.updateWorkspaceActions();
        });
        for (const selector of ['#fmLayoutSplit', '#fmLeftPane .fm-action-menu-more > summary']) {
            const box = await page.locator(selector).boundingBox();
            expect(box.x + box.width, selector).toBeLessThanOrEqual(768);
        }
    });
});
