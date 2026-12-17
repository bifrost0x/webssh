const {test, expect} = require('playwright/test');
const {openMore, login, openProfileManagement} = require('./helpers');

const setLanguage = (page, language) => page.evaluate(value => window.i18n.setLanguage(value), language);

// Pairs of visible elements that cover each other.
const overlaps = (page, selector) => page.locator(selector).evaluateAll(elements => {
    const boxes = elements.filter(element => element.offsetWidth).map(element => ({
        text: element.textContent.trim().slice(0, 24), box: element.getBoundingClientRect(),
    }));
    return boxes.flatMap((a, index) => boxes.slice(index + 1)
        .filter(b => a.box.left < b.box.right - 1 && b.box.left < a.box.right - 1
            && a.box.top < b.box.bottom - 1 && b.box.top < a.box.bottom - 1)
        .map(b => `${a.text} / ${b.text}`));
});

test('navigation labels stay apart in every language', async ({page}) => {
    await login(page);
    for (const language of ['en', 'de', 'es', 'fr', 'vi', 'zh']) {
        await setLanguage(page, language);
        for (const width of [1002, 1024, 1120, 1280, 1351, 1366, 1440]) {
            await page.setViewportSize({width, height: 800});
            const clipped = await page.locator('.global-nav-item, .header-buttons > *').evaluateAll(items => items
                .filter(item => item.offsetWidth && item.scrollWidth > item.clientWidth + 1).map(item => item.id));
            expect(clipped, `${language} at ${width}px`).toEqual([]);
            expect(await overlaps(page, '.global-nav-item, #shellSearchBtn, #shellConnectBtn, .account-btn-header'), `${language} at ${width}px`).toEqual([]);
        }
    }
});

test('both command filters can be used at every width', async ({page}) => {
    await login(page);
    await page.locator('#commandLibraryBtn').click();
    await expect(page.locator('#commandsList .command-inspect-button').first()).toBeVisible();
    const parts = '#commandLibraryPanel .command-toolbar :is(.management-search-control, .management-panel-actions button, .command-source-filter)';
    for (const language of ['en', 'de']) {
        await setLanguage(page, language);
        for (const width of [700, 768, 1024, 1100, 1440]) {
            await page.setViewportSize({width, height: 800});
            expect(await overlaps(page, parts), `${language} at ${width}px`).toEqual([]);
        }
    }
    await page.locator('#commandsList .command-inspect-button').first().click();
    await expect(page.locator('#commandLibraryPanel')).toHaveClass(/has-details/);
    for (const width of [1150, 1280, 1440]) {
        await page.setViewportSize({width, height: 800});
        expect(await overlaps(page, parts), `details at ${width}px`).toEqual([]);
    }
});

for (const width of [320, 390, 800, 1024, 1440]) {
    test(`the Hosts toolbar menus open inside the window at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 800});
        await login(page);
        await openProfileManagement(page);
        const menus = page.locator('#profileManagementView .management-toolbar-menu');
        for (const index of [0, 1]) {
            await menus.nth(index).locator('summary').click();
            const box = await menus.nth(index).locator(':scope > :not(summary)').boundingBox();
            expect(box.x).toBeGreaterThanOrEqual(0);
            expect(box.x + box.width).toBeLessThanOrEqual(width);
            await menus.nth(index).locator('summary').click();
        }
    });
}

test('the host editor shows the full way back to the list', async ({page}) => {
    await page.setViewportSize({width: 1000, height: 800});
    await login(page);
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    const back = page.locator('#profileEditorView .inspector-return:visible');
    await expect(back.locator('.inspector-return-label')).toBeVisible();
    expect(await back.evaluate(button => button.scrollWidth <= button.clientWidth + 1)).toBe(true);
});

test.describe('landscape phone', () => {
    test.use({hasTouch: true, viewport: {width: 844, height: 390}});
    test('the More menu names its destinations', async ({page}) => {
        await login(page);
        await openMore(page);
        await expect(page.locator('#overviewNavBtn span:not(.material-icons)')).toBeVisible();
        await expect(page.locator('#automationNavBtn span:not(.material-icons)')).toBeVisible();
    });
});

test('a short window scrolls to the last saved host', async ({page}) => {
    await page.setViewportSize({width: 1024, height: 400});
    await login(page);
    await openProfileManagement(page);
    const view = page.locator('#profileManagementView');
    expect(await view.evaluate(element => getComputedStyle(element).overflowY)).toBe('auto');
    const last = page.locator('#profileManagementList [data-profile-card-id]').last();
    await last.scrollIntoViewIfNeeded();
    await expect(last).toBeInViewport({ratio: 1});
});

test('a loading line fills the workspace until the app has started', async ({page}) => {
    await login(page);
    await expect(page.locator('#appLoading')).toHaveCount(0);
    let release;
    const held = new Promise(resolve => { release = resolve; });
    await page.route('**/static/js/app.js*', async route => { await held; await route.continue(); });
    await page.goto('/', {waitUntil: 'commit'});
    await expect(page.locator('#appLoading')).toBeVisible();
    release();
    await expect(page.locator('#appLoading')).toHaveCount(0);
});

test('a signed-out error page keeps the theme of the sign-in page', async ({page}) => {
    await page.goto('/login');
    await page.evaluate(() => {
        localStorage.setItem('websshTheme', 'paper');
        document.querySelector('input[name=csrf_token]').value = 'expired';
    });
    await page.locator('#username').fill('nobody');
    await page.locator('#password').fill('not-a-password');
    await page.locator('form button[type=submit]').first().click();
    await expect(page.locator('[data-i18n="auth.formExpired"]')).toBeVisible();
    await expect(page.locator('body')).toHaveAttribute('data-theme', 'paper');
});

test('host cards outside the window are not rendered, except while arranging', async ({page}) => {
    await login(page);
    await page.locator('#overviewNavBtn').click();
    const card = page.locator('.od-host').first();
    await expect(card).toHaveCSS('content-visibility', 'auto');
    // Read in the same step: the next render of the overview resets the mark.
    expect(await page.locator('.od-host-grid').first().evaluate(grid => {
        grid.dataset.arranging = 'true';
        return getComputedStyle(grid.querySelector('.od-host')).contentVisibility;
    })).toBe('visible');
});
