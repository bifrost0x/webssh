const { test, expect } = require('playwright/test');
const { login, assertNoExternalRequests } = require('./helpers');

for (const [language, stayLabel] of Object.entries({
    en: 'Stay signed in', vi: 'Duy trì đăng nhập', de: 'Angemeldet bleiben', fr: 'Rester connecté', es: 'Mantener la sesión', zh: '保持登录',
})) {
    test(`authentication expiry warnings can be dismissed without delaying expiry in ${language}`, async ({ page }) => {
        await page.setViewportSize({ width: language === 'de' ? 390 : 1440, height: 900 });
        await login(page);
        const message = await page.evaluate(async lang => {
            await window.i18n.setLanguage(lang);
            let now = 1000;
            const timers = [];
            const guard = window.AuthSessionGuard.create({
                expiresAt: 301000, serverNow: 1000, now: () => now,
                setTimeout: (callback, delay) => { timers.push({ callback, delay }); return timers.length; },
            });
            window.__advanceAuthWarning = () => {
                const timer = timers.shift();
                now += timer.delay;
                timer.callback();
            };
            window.__authWarningTimers = timers;
            guard.schedule();
            return window.i18n.t('authSession.expiringFive');
        }, language);
        const notices = page.locator('#notificationContainer .notification');
        const first = notices.filter({ hasText: message });
        await expect(first).toBeVisible();
        // Closing the notice keeps the expiry; only "stay signed in" extends.
        await expect(first.getByRole('button', { name: stayLabel, exact: true })).toBeVisible();
        await first.locator('.notification-close').click();
        await expect(first).toHaveCount(0);
        await expect(page).toHaveURL(/\/$/);
        expect(await page.evaluate(() => window.__authWarningTimers[0].delay)).toBe(240000);

        const finalMessage = await page.evaluate(() => {
            window.__advanceAuthWarning();
            return window.i18n.t('authSession.expiringOne');
        });
        const final = notices.filter({ hasText: finalMessage });
        await expect(final).toBeVisible();
        await expect(final.getByRole('button', { name: stayLabel, exact: true })).toBeVisible();
        await final.locator('.notification-close').focus();
        await page.keyboard.press('Enter');
        await expect(final).toHaveCount(0);
        expect(await page.evaluate(() => window.__authWarningTimers[0].delay)).toBe(60000);
        await expect(page).toHaveURL(/\/$/);

        // At the server's cap (12 hours after sign-in) "stay signed in" is
        // answered with extended:false; the notice asks to sign in again.
        const refused = await page.evaluate(async () => {
            const guard = window.AuthSessionGuard.create({
                expiresAt: 301000, serverNow: 1000, now: () => 1000,
                setTimeout: () => 0,
                fetch: async () => ({
                    ok: true, status: 200,
                    json: async () => ({ extended: false, expires_at_ms: 301000, server_now_ms: 1000 }),
                }),
            });
            return { extended: await guard.extend(), text: window.i18n.t('authSession.extendRefused') };
        });
        expect(refused.extended).toBe(false);
        expect(refused.text).not.toBe('authSession.extendRefused');
        await expect(notices.filter({ hasText: refused.text })).toBeVisible();
        await expect(page).toHaveURL(/\/$/);
        await assertNoExternalRequests(page);
    });
}
