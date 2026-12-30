const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

// Blink's numbers: a fine primary pointer (4), with (6) and without (4) a touch screen beside it.
test.use({
    hasTouch: false, isMobile: false,
    launchOptions: {args: ['--blink-settings=primaryPointerType=4,availablePointerTypes=6']},
});

async function keysShown(page) {
    await login(page);
    await page.evaluate(() => {
        SessionManager.createSession({session_id: 'pen', host: 'pen.example', username: 'ops', port: 22});
        SessionManager.assignSessionToPane('pen', 0);
        SessionManager.switchSession('pen');
    });
    expect(await page.evaluate(() => [matchMedia('(pointer: fine)').matches, matchMedia('(any-pointer: coarse)').matches])).toEqual([true, true]);
    await expect(page.locator('.terminal-pane.active .xterm-screen')).toBeVisible();
    return page.locator('#mobileKeyRow [data-terminal-key]').evaluateAll(buttons => buttons.filter(button => button.getClientRects().length).length);
}

for (const [width, height] of [[390, 780], [780, 390]]) {
    test.describe(`phone ${width}x${height}`, () => {
        test.use({viewport: {width, height}, screen: {width, height}});
        test('a phone with a pen or a mouse keeps the terminal keys', async ({page}) => {
            expect(await keysShown(page)).toBe(13);
        });
    });
}

for (const width of [500, 900, 1366]) {
    test.describe(`window of ${width}px`, () => {
        test.use({viewport: {width, height: 700}, screen: {width: 1366, height: 768}});
        test('a computer with a touch screen gets no terminal keys', async ({page}) => {
            expect(await keysShown(page)).toBe(0);
        });
    });
}
