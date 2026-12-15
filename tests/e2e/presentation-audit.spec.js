const {test, expect} = require('playwright/test');
const {openView, login, installExternalRequestGuard, assertNoExternalRequests, reviewScreenshot, THEMES, withoutTransitions} = require('./helpers');
const languages = ['en', 'vi', 'de', 'fr', 'es', 'zh'];

async function navigate(page, selector) {
    await openView(page, {'#overviewNavBtn': 'overview', '#manageProfilesBtn': 'hosts', '#commandLibraryBtn': 'commands', '#fileTransferBtn': 'files'}[selector]);
}
async function records(page) {
    // Test-only records; never saved to the account or bundled in the app.
    await page.evaluate(() => {
        ProfileManager.setProfiles(Array.from({length: 5}, (_, index) => ({
            id: `audit-${index}`, name: `Server ${index + 1}`, group: `Group ${index + 1}`,
            host: `audit-${index}.example.invalid`, username: 'audit', auth_type: 'password',
            jump_host_id: index < 2 ? 'audit-jump' : null, favorite: index === 0,
        })));
        JumpHostManager.setJumpHosts([{id: 'audit-jump', name: 'Bastion'}]);
    });
}
async function capture(page, name) {
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await reviewScreenshot(page, {path: test.info().outputPath(`${name}.png`), animations: 'disabled'});
}
async function contrast(page, selector, backgroundSelector) {
    return page.evaluate(({selector, backgroundSelector}) => {
        const element = document.querySelector(selector);
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = 1;
        const context = canvas.getContext('2d', {willReadFrequently: true});
        const rgba = color => {
            context.clearRect(0, 0, 1, 1);
            context.fillStyle = color;
            context.fillRect(0, 0, 1, 1);
            return [...context.getImageData(0, 0, 1, 1).data];
        };
        const background = target => {
            const color = rgba(getComputedStyle(target).backgroundColor);
            if (color[3] === 255) return color;
            const below = target.parentElement ? background(target.parentElement) : [255, 255, 255];
            return color.slice(0, 3).map((c, i) => c * color[3] / 255 + below[i] * (1 - color[3] / 255));
        };
        const luminance = color => color.slice(0, 3).map(c => c / 255).map(c => c <= .04045 ? c / 12.92 : ((c + .055) / 1.055) ** 2.4)
            .reduce((sum, c, i) => sum + c * [.2126, .7152, .0722][i], 0);
        const foreground = luminance(rgba(getComputedStyle(element).color));
        const bg = luminance(background(backgroundSelector ? document.querySelector(backgroundSelector) : element));
        return (Math.max(foreground, bg) + .05) / (Math.min(foreground, bg) + .05);
    }, {selector, backgroundSelector});
}

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test('presentation contrast and route accents in every theme', async ({page}) => {
    test.setTimeout(90_000);
    const themes = async check => {
        for (const theme of THEMES) {
            await page.evaluate(theme => { document.body.dataset.theme = theme; }, theme);
            await check(theme);
        }
    };
    await page.setViewportSize({width: 1440, height: 1024});
    await login(page);
    await withoutTransitions(page);
    await records(page);
    await navigate(page, '#overviewNavBtn');
    await page.locator('#overviewSearch').fill('Server');
    await expect(page.locator('#overviewHostList .od-host-name')).toHaveCount(5);
    await expect(page.locator('#odTopology')).toContainText('Bastion');
    await themes(async theme => {
        for (const selector of ['#overviewNewHost', '#overviewSearch', '#overviewTitle', '#overviewHostsTitle', '.od-kpi-value', '.od-host-name', '.od-connect']) {
            expect(await contrast(page, selector), `${theme}: ${selector}`).toBeGreaterThanOrEqual(4.5);
        }
        await page.locator('#overviewNewHost').hover();
        expect(await contrast(page, '#overviewNewHost'), `${theme}: create host hover`).toBeGreaterThanOrEqual(4.5);
        await page.mouse.move(0, 0);
        await capture(page, `theme-${theme}-overview`);
    });
    await page.locator('#overviewOpenMap').click();
    await expect(page.locator('.ssh-map-dialog')).toContainText('Bastion');
    await themes(theme => capture(page, `theme-${theme}-routes`));
    await page.keyboard.press('Escape');
    await navigate(page, '#manageProfilesBtn');
    await themes(theme => capture(page, `theme-${theme}-hosts`));
    await page.goto('/settings#preferences');
    await withoutTransitions(page);
    await themes(theme => capture(page, `theme-${theme}-settings`));
});

for (const language of languages) {
    for (const width of [1440, 390]) {
        test(`translated navigation and content in ${language} at ${width}px`, async ({page, browser}) => {
            await page.setViewportSize({width, height: 1024});
            await login(page);
            await records(page);
            await page.evaluate(language => i18n.setLanguage(language), language);
            const unchangedNames = ['Server 1', 'Server 2', 'Server 3', 'Server 4', 'Server 5'];
            await navigate(page, '#overviewNavBtn');
            await expect(page.locator('html')).toHaveAttribute('lang', language);
            await page.locator('#overviewSearch').fill('Server');
            await expect(page.locator('#overviewHostList .od-host-name')).toHaveText(unchangedNames);
            await expect(page.locator('#overviewTitle')).toHaveText(await page.evaluate(() => i18n.t('overviewWorkspace.' + (new Date().getHours() < 11 ? 'greetingMorning' : new Date().getHours() < 18 ? 'greetingDay' : 'greetingEvening')).replace('{name}', 'e2e_admin')));
            await expect(page.locator('#connectionOverview')).not.toContainText(/homelab|demo|placeholder/i);
            await capture(page, `language-${language}-${width}-overview`);
            await expect(page.locator('#odTopology')).toContainText('Bastion');
            await page.locator('#overviewOpenMap').click();
            await expect(page.locator('.ssh-map-dialog')).toContainText('Bastion');
            await capture(page, `language-${language}-${width}-routes`);
            await page.keyboard.press('Escape');
            for (const [selector, name] of [['#manageProfilesBtn', 'hosts'], ['#commandLibraryBtn', 'commands'], ['#fileTransferBtn', 'files']]) {
                await navigate(page, selector);
                await capture(page, `language-${language}-${width}-${name}`);
            }
            await page.goto('/settings#preferences');
            await page.evaluate(language => i18n.setLanguage(language), language);
            await capture(page, `language-${language}-${width}-settings`);
            // All directly translated DOM labels use this locale, never raw keys.
            const invalid = await page.evaluate(() => [...document.querySelectorAll('[data-i18n]')]
                .filter(el => el.getClientRects().length && el.textContent.trim() !== i18n.t(el.dataset.i18n).trim())
                .map(el => el.dataset.i18n));
            expect(invalid).toEqual([]);
            // Exercise the public auth bundle separately from the full app bundle.
            // An authenticated settings response can refresh its session cookie
            // after clearCookies(). Keep public auth in its own empty cookie jar.
            const publicContext = await browser.newContext({
                baseURL: new URL(page.url()).origin,
                viewport: {width, height: 1024},
            });
            let publicPage;
            try {
                publicPage = await publicContext.newPage();
                installExternalRequestGuard(publicPage);
                await publicPage.goto('/');
                await expect(publicPage.locator('.alert[data-i18n="auth.loginRequired"]')).toBeVisible();
                await publicPage.evaluate(language => i18n.setLanguage(language), language);
                await expect(publicPage.locator('.alert')).toHaveText(await publicPage.evaluate(() => i18n.t('auth.loginRequired')));
                await publicPage.locator('#username').fill('missing_audit_account');
                await publicPage.locator('#password').fill('incorrect');
                await publicPage.locator('#localLoginForm button[type="submit"]').click();
                await expect(publicPage.locator('.alert[data-i18n="auth.invalidCredentials"]')).toHaveText(await publicPage.evaluate(() => i18n.t('auth.invalidCredentials')));
                await capture(publicPage, `language-${language}-${width}-login`);
            } finally {
                try {
                    if (publicPage) await assertNoExternalRequests(publicPage);
                } finally {
                    await publicContext.close();
                }
            }
        });
    }
}
