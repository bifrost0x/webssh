const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

const top = (page, panel) => page.locator(`#odBoard > [data-panel="${panel}"]`).evaluate(element => element.getBoundingClientRect().top);

test('on a phone the hosts follow the key figures until the panels are arranged', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await login(page, 'e2e_admin', {workspace: false});
    const figures = page.locator('.od-kpi');
    await expect(figures).toHaveCount(4);
    await expect(page.locator('#overviewHostList .od-host').first()).toBeAttached();
    // Offsets ignore the entrance animation.
    const [first, second] = await figures.evaluateAll(list => list.map(figure => figure.offsetTop));
    expect(first).toBe(second);
    expect(await top(page, 'hosts')).toBeLessThan(await top(page, 'topology'));
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

    // Arranging shows the order that is stored for every screen.
    await page.locator('#overviewCustomize').click();
    expect(await top(page, 'topology')).toBeLessThan(await top(page, 'hosts'));
    await page.locator('#odLayoutDone').click();
    expect(await top(page, 'hosts')).toBeLessThan(await top(page, 'topology'));

    await page.setViewportSize({width: 1440, height: 900});
    await expect.poll(async () => await top(page, 'topology') < await top(page, 'hosts')).toBe(true);
});
