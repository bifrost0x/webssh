const fs = require('node:fs');
const path = require('node:path');
const { expect } = require('playwright/test');
const e2ePort = process.env.WEBSSH_E2E_PORT || '4173';
const allowedLocalHost = new URL(`http://127.0.0.1:${e2ePort}`).host;

function installExternalRequestGuard(page) {
    const externalRequests = [];
    page.on('request', request => {
        const url = new URL(request.url());
        if (!['http:', 'ws:', 'data:', 'blob:'].includes(url.protocol)) {
            externalRequests.push(request.url());
            return;
        }
        if (['http:', 'ws:'].includes(url.protocol)
                && url.host !== allowedLocalHost) {
            externalRequests.push(request.url());
        }
    });
    page.__externalRequests = externalRequests;
}

async function login(page, username = 'e2e_admin', {workspace = true, startPage = false, tour = 'acknowledged'} = {}) {
    installExternalRequestGuard(page);

    // Most specs start behind the sign-in, so the form is posted without
    // rendering its page; the auth specs sign in through it. Every test still
    // gets a session of its own.
    const form = await (await page.request.get('/login')).text();
    const signedIn = await page.request.post('/login', {
        form: {csrf_token: form.match(/name="csrf_token" value="([^"]+)"/)[1], username, password: 'browser-password'},
        maxRedirects: 0,
    });
    expect(signedIn.status()).toBe(302);
    const tourState = page.waitForResponse(response => response.url().endsWith('/api/account/tour') && response.request().method() === 'GET');
    await page.goto('/');
    await expect(page).toHaveURL(/\/$/);
    if ((await (await tourState).json()).state === 'new') {
        await page.locator('.intro-tour').getByRole('button', {name: 'Skip tour', exact: true}).click();
        await expect(page.locator('.intro-tour')).toHaveCount(0);
    }
    if (tour === 'acknowledged') {
        const response = await page.request.post('/api/account/tour', {data:{state:'completed',acknowledged:true},headers:{'X-CSRFToken':await page.locator('meta[name="csrf-token"]').getAttribute('content')}});
        expect(response.ok()).toBe(true);
    }
    await waitForInventory(page);
    if (workspace) await openWorkspace(page);
    // Phones start on the hosts. Tests that stay outside the workspace mean the Overview.
    else if (!startPage) await showOverview(page);
}

// Readiness of the workspace after sign-in. The poll returns every flag,
// so a timeout names the part that did not arrive.
const inventoryReady = {
    profiles: true, keys: true, jumpHosts: true, socksProxies: true, socket: true, jumpHostList: true,
};

async function waitForInventory(page) {
    await expect.poll(() => page.evaluate(() => ({
        profiles: window.ProfileManager?.profilesLoaded === true,
        keys: window.ProfileManager?.keysLoaded === true,
        jumpHosts: window.JumpHostManager?.loaded === true,
        socksProxies: window.SocksProxyManager?.loaded === true,
        socket: window.socket?.connected === true,
        jumpHostList: Array.isArray(window.JumpHostManager?.jumpHosts),
    }))).toEqual(inventoryReady);
}

async function openWorkspace(page) {
    const desktopNav = page.locator('#workspaceNavBtn');
    // Phones and tablets have no button for it: a session or a new connection opens the workspace there.
    if (await desktopNav.isVisible()) await desktopNav.click();
    else await page.evaluate(() => window.primaryWorkspaceController.showWorkspaces());
    await pageEntered(page);
}

// Phones and tablets: the More page. The terminal of a phone covers the dock.
async function openMore(page) {
    const more = page.locator('#mobileMoreBtn');
    if (!await more.isVisible()) await page.locator('#compactBack').click();
    await more.click();
}

// Opens a view by its navigation button, which small screens keep on the More page or in the dock.
async function openView(page, view) {
    if (view === 'workspaces') return openWorkspace(page);
    const ids = {overview: 'overviewNavBtn', hosts: 'manageProfilesBtn', commands: 'commandLibraryBtn', files: 'fileTransferBtn', automation: 'automationNavBtn'};
    let button = page.locator(`#${ids[view]}`);
    if (!await button.isVisible()) {
        if (view === 'hosts') button = page.locator('#compactManageHosts');
        if (view === 'files') button = page.locator('[data-mobile-view="files"]');
        if (!await button.isVisible()) await openMore(page);
    }
    await button.click();
}

// Phones and tablets open the session tools from the bar above the terminal.
// On wide screens the tabs of the tools are always there.
async function openSessionTools(page, tool = 'notes') {
    if (!await page.locator('#compactSessionMenuBtn').isVisible()) return;
    if (tool === 'files') return page.locator('#compactFiles').click();
    if (tool === 'commands') return page.locator('#compactCommands').click();
    await page.locator('#compactSessionMenuBtn').click();
    await page.locator(tool === 'notes' ? '#mobileToolsAction' : '#compactMonitorAction').click();
}

// After a page load a phone shows its hosts where other windows show the Overview.
async function showOverview(page) {
    if (await page.locator('#compactHosts').isVisible() && !await page.locator('#connectionOverview').isVisible()) await openView(page, 'overview');
}

// The connection dialog: the plus of the tab row, or that of the open sessions on small screens.
async function openQuickConnect(page) {
    const plus = page.locator('#newTabBtn');
    if (await plus.isVisible()) return plus.click();
    const sessions = page.locator('[data-mobile-view="sessions"]');
    if (!await sessions.isVisible()) await page.locator('#compactBack').click();
    await sessions.click();
    await page.locator('#compactAdd').click();
}

// The SMB entry of the host list, on small screens that of the chooser.
function newSmbShare(page) {
    return page.locator('#shellNewSmb:visible, #fmSourceLauncher.show #fmNewSmbSource');
}

// A place Files can open: a row of the host list beside the files, on small
// screens a row of the chooser. The key is that of the source catalogue.
function filePlace(page, key) {
    const listed = key.startsWith('profile:') ? key.replace('profile:', 'host:') : `place:${key}`;
    return page.locator(`#shellGroups:visible [data-overview-key="${listed}"], #fmSourceLauncher.show [data-source-key="${key}"]`);
}

// Account entries: a menu on wide screens, part of the More page on small ones.
async function openAccountMenu(page) {
    const button = page.locator('#accountBtnHeader');
    if (await button.isVisible()) await button.click();
    else await openMore(page);
}

// A page slides in when it opens. Its position counts once it has arrived.
async function pageEntered(page) {
    await expect.poll(() => page.evaluate(() => document.getAnimations()
        .filter(animation => animation.animationName === 'ws-surface-open' && animation.playState === 'running').length)).toBe(0);
}

// Side panels slide, and what lies beside them takes its size after that.
async function panelsAtRest(page) {
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await expect.poll(() => page.evaluate(() => document.getAnimations().filter(animation => animation.playState === 'running'
        && animation.effect.getTiming().iterations !== Infinity).length)).toBe(0);
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
}

async function installSshConnectTrap(page) {
    await page.evaluate(() => {
        if (window.__sshConnectOriginalEmit) {
            window.socket.emit = window.__sshConnectOriginalEmit;
        }
        const originalEmit = window.socket.emit.bind(window.socket);
        window.__sshConnectOriginalEmit = originalEmit;
        window.__sshConnectAttempts = [];
        window.socket.emit = function wrappedEmit(event, ...args) {
            if (event !== 'ssh_connect') {
                return originalEmit(event, ...args);
            }

            const acknowledgement = typeof args.at(-1) === 'function'
                ? args.pop()
                : null;
            const payload = structuredClone(args[0]);
            window.__sshConnectAttempts.push({
                payload,
                hadAcknowledgement: Boolean(acknowledgement),
            });

            queueMicrotask(() => {
                if (acknowledgement) {
                    acknowledgement({
                        success: false,
                        error: 'E2E intercepted local SSH connect',
                    });
                    return;
                }
                window.socket.listeners('ssh_error').forEach(listener => listener({
                    error: 'E2E intercepted local SSH connect',
                    client_request_id: payload.client_request_id,
                }));
            });
            return window.socket;
        };
    });
}

async function observeConnectionModal(page) {
    await page.evaluate(() => {
        window.__connectionModalShows = 0;
        window.__connectionModalObserver?.disconnect();
        const modal = document.getElementById('connectionModal');
        window.__connectionModalObserver = new MutationObserver(() => {
            if (modal.classList.contains('show')) {
                window.__connectionModalShows += 1;
            }
        });
        window.__connectionModalObserver.observe(modal, {
            attributes: true,
            attributeFilter: ['class'],
        });
    });
}

async function installKeyUploadTrap(page) {
    await page.evaluate(() => {
        if (window.__keyUploadOriginalEmit) {
            window.socket.emit = window.__keyUploadOriginalEmit;
        }
        const originalEmit = window.socket.emit.bind(window.socket);
        window.__keyUploadOriginalEmit = originalEmit;
        window.__keyUploadAttempts = [];
        window.socket.emit = function wrappedEmit(event, ...args) {
            if (event !== 'upload_key') {
                return originalEmit(event, ...args);
            }
            const acknowledgement = typeof args.at(-1) === 'function'
                ? args.pop()
                : null;
            const payload = structuredClone(args[0]);
            window.__keyUploadAttempts.push(payload);
            queueMicrotask(() => acknowledgement?.({
                success: true,
                key: {
                    id: 'e2e-inline-key',
                    name: payload.name,
                    key_type: 'ED25519',
                    uploaded_at: new Date().toISOString(),
                },
            }));
            return window.socket;
        };
    });
}

async function keyUploadAttempts(page) {
    return page.evaluate(() => window.__keyUploadAttempts || []);
}

async function sshAttempts(page) {
    return page.evaluate(() => window.__sshConnectAttempts || []);
}

async function restoreSshConnect(page) {
    await page.evaluate(() => {
        if (window.__sshConnectOriginalEmit) {
            window.socket.emit = window.__sshConnectOriginalEmit;
            delete window.__sshConnectOriginalEmit;
        }
        window.__sshConnectAttempts = [];
    });
}

async function openProfileManagement(page) {
    await waitForInventory(page);
    await openView(page, 'hosts');
    await expect(page.locator('#profileManagementModal')).toHaveClass(/show/);
    await expect(page.locator('#profileManagementView')).not.toHaveClass(/hidden/);
}

// Choose a saved host in the list and open it in the editor.
async function editHost(page, row) {
    await row.click();
    await page.locator('#profileDetailView [data-profile-action="edit"]').click();
    await expect(page.locator('#profileEditorForm')).toBeVisible();
}

async function openKeyManagement(page) {
    await openProfileManagement(page);
    await page.locator('#profileManagementModal [data-connection-asset="keys"]').click();
    await expect(page.locator('#keyManagementModal')).toHaveClass(/show/);
}

async function launchProfile(page, name) {
    const exactName = new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')},`);
    const card = page.getByRole('button', {name: exactName}).and(page.locator('.profile-launcher-card'));
    await expect(card).toHaveCount(1);
    await card.click();
}

// Screenshots that only serve a later visual review and are never
// compared. WEBSSH_E2E_REVIEW_SCREENSHOTS=0 leaves them out to save their
// rendering time; a failing test still gets Playwright's own failure
// screenshot.
async function reviewScreenshot(target, options) {
    if (process.env.WEBSSH_E2E_REVIEW_SCREENSHOTS === '0') return;
    await target.screenshot(options);
}

// The e2e server answers over plain HTTP, so the workspace page reports that
// its request failed the HTTPS checks and skips the endpoints that need HTTPS.
// Specs that answer those endpoints themselves set the transport they test.
// The flags are set on the body before the page scripts run; a rewritten
// document response would lose its local address space in Chromium and
// with it the realtime connection to the loopback server.
async function setPageTransport(page, transport = {}) {
    const attributes = {};
    if (transport.reachedOverHttps !== undefined) attributes['data-reached-over-https'] = String(transport.reachedOverHttps);
    if (transport.automationSecure !== undefined) attributes['data-automation-secure'] = String(transport.automationSecure);
    await page.addInitScript(values => {
        const apply = body => Object.entries(values).forEach(([name, value]) => {
            if (body.hasAttribute(name)) body.setAttribute(name, value);
        });
        new MutationObserver((changes, observer) => {
            if (!document.body) return;
            apply(document.body);
            observer.disconnect();
        }).observe(document, {childList: true, subtree: true});
    }, attributes);
}

// Answers the in-app confirmation (js/confirm-dialog.js) and returns its
// text: the title, then the details.
async function answerConfirm(page, accept = true) {
    const dialog = page.locator('dialog.confirm-dialog[open]');
    await expect(dialog).toBeVisible();
    const text = (await dialog.locator('h3, p').allInnerTexts()).join('\n\n');
    await dialog.locator('.modal-footer button').nth(accept ? 1 : 0).click();
    await expect(dialog).toHaveCount(0);
    return text;
}

async function assertNoExternalRequests(page) {
    expect(page.__externalRequests || []).toEqual([]);
}

async function assertRouteGeometry(page) {
    await expect.poll(() => page.locator('.ssh-route-canvas').evaluate(canvas => {
        const frame=canvas.getBoundingClientRect(), scale=Number(canvas.dataset.scale)||1;
        const paths=[...canvas.querySelectorAll(':scope > svg > path')];
        const targets=[...canvas.querySelectorAll('.ssh-route-branch')].flatMap(branch => {
            const source=branch.querySelector('.ssh-route-source');
            return source ? [source,branch.querySelector('.ssh-route-destinations')] : [branch.querySelector('.ssh-route-destinations')];
        });
        if(!targets.length || targets.length!==paths.length)return Infinity;
        const vertical=innerWidth<600 || (!canvas.closest('dialog') && canvas.parentElement.clientWidth<620);
        return Math.max(...targets.map((target,index)=>{
            const d=paths[index].getAttribute('d').split(' m ')[0];
            const values=d.match(/-?\d+(?:\.\d+)?(?:e[+-]?\d+)?/gi).map(Number);
            const elbow=d.includes(' H '), x=values.at(elbow?-1:-2), y=values.at(elbow?-2:-1);
            const r=target.getBoundingClientRect();
            const tx=vertical&&!elbow?r.left+r.width/2:r.left, ty=vertical&&!elbow?r.top:r.top+r.height/2;
            return Math.hypot(frame.left+x*scale-tx,frame.top+y*scale-ty);
        }));
    }), {message:'Every route arrow must end on its destination after layout changes'}).toBeLessThan(2);
}

// Every theme a user can pick, in the order static/js/theme-preference.js
// lists them.
const THEMES = Object.freeze((() => {
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/theme-preference.js'), 'utf8');
    const list = source.match(/const THEMES = new Set\(\[([^\]]*)\]\)/);
    if (!list) throw new Error('theme-preference.js: THEMES not found');
    return [...list[1].matchAll(/'([^']+)'/g)].map(match => match[1]);
})());

// For checks that switch themes on one page: a theme counts with its settled
// colours and layout, not with the transition from the previous one.
async function withoutTransitions(page) {
    await page.addStyleTag({content: '*, *::before, *::after { transition: none !important; }'});
}

// The CSRF token of the page as the server rendered it.
async function csrfToken(page) {
    return page.locator('meta[name="csrf-token"]').getAttribute('content');
}

// Automation: the editor with a new workflow, empty or from an example, a
// command set ("set:<id>") or with a saved one.
async function newWorkflow(page, template = '') {
    await expect(page.locator('#automationApp')).not.toHaveAttribute('inert', '');
    if (!await page.locator('#workflowStart').isVisible()) await page.locator('#newRunbook').click();
    await page.locator(`#workflowTemplates [data-template="${template}"]`).click();
}
async function showWorkflow(page, name) {
    await expect(page.locator('#automationApp')).not.toHaveAttribute('inert', '');
    const back = page.locator('#workflowDetail .automation-detail-back');
    if (await back.isVisible()) await back.click();
    await page.locator('#runbookList .automation-library-entry').filter({hasText: name}).click();
    return page.locator('#workflowDetail');
}
async function editWorkflow(page, name) {
    await (await showWorkflow(page, name)).getByRole('button', {name: 'Edit', exact: true}).click();
    await expect(page.locator('#auto-runbooks')).toBeVisible();
}
// The command of the open step.
const stepCommand = page => page.locator('.automation-step.is-active textarea');
async function runOnSchedule(page) {
    await page.locator('[name="automationWhen"][value="schedule"]').check();
}

// Opens a page of the Settings Center by its address, like a link to it.
/** The infrastructure panel with the routes drawn as lines, as a user who chose Classic sees it. Call before login. */
async function useClassicMap(page) {
    await page.addInitScript(() => localStorage.setItem('webssh:overview-map-view', 'classic'));
}
async function openSettings(page, section) {
    await page.evaluate(name => { window.location.hash = name; }, section);
}

module.exports = {
    useClassicMap,
    openSettings,
    editHost,
    newWorkflow,
    showWorkflow,
    editWorkflow,
    stepCommand,
    runOnSchedule,
    THEMES,
    withoutTransitions,
    csrfToken,
    assertRouteGeometry,
    openWorkspace,
    openMore,
    openQuickConnect,
    filePlace,
    newSmbShare,
    showOverview,
    openView,
    openSessionTools,
    openAccountMenu,
    pageEntered,
    panelsAtRest,
    assertNoExternalRequests,
    installExternalRequestGuard,
    installKeyUploadTrap,
    installSshConnectTrap,
    keyUploadAttempts,
    launchProfile,
    login,
    waitForInventory,
    openKeyManagement,
    openProfileManagement,
    observeConnectionModal,
    restoreSshConnect,
    reviewScreenshot,
    setPageTransport,
    answerConfirm,
    sshAttempts,
};
