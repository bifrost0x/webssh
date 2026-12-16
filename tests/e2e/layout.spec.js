const { test, expect } = require('playwright/test');
const { login, openSettings } = require('./helpers');

async function authGeometry(page) {
    return page.evaluate(() => {
        const dock = document.querySelector('.auth-access-dock');
        const dockRect = dock.getBoundingClientRect();
        const contextRect = document.querySelector('.auth-context-panel')
            ?.getBoundingClientRect();
        const formRect = document.querySelector('.auth-form-panel')
            ?.getBoundingClientRect();
        const visibleChildren = Array.from(dock.querySelectorAll('*')).filter(element => {
            const style = getComputedStyle(element);
            const rect = element.getBoundingClientRect();
            return style.display !== 'none'
                && style.visibility !== 'hidden'
                && rect.width > 0
                && rect.height > 0;
        });
        const escapedChildren = visibleChildren.filter(element => {
            const rect = element.getBoundingClientRect();
            return rect.left < dockRect.left - 1
                || rect.right > dockRect.right + 1;
        }).map(element => ({
            id: element.id,
            className: element.className,
            text: element.textContent.trim().slice(0, 80),
        }));
        return {
            viewportWidth: innerWidth,
            viewportHeight: innerHeight,
            documentWidth: document.documentElement.scrollWidth,
            bodyWidth: document.body.scrollWidth,
            documentHeight: document.documentElement.scrollHeight,
            bodyHeight: document.body.scrollHeight,
            dock: {
                left: dockRect.left,
                right: dockRect.right,
                top: dockRect.top,
                bottom: dockRect.bottom,
                width: dockRect.width,
                height: dockRect.height,
            },
            context: contextRect ? {
                left: contextRect.left,
                right: contextRect.right,
                top: contextRect.top,
                bottom: contextRect.bottom,
                width: contextRect.width,
            } : null,
            form: formRect ? {
                left: formRect.left,
                right: formRect.right,
                top: formRect.top,
                bottom: formRect.bottom,
                width: formRect.width,
            } : null,
            escapedChildren,
        };
    });
}

async function expectAuthContained(page, { allowVerticalScroll = false } = {}) {
    const layout = await authGeometry(page);
    expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.bodyWidth).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.dock.left).toBeGreaterThanOrEqual(0);
    expect(layout.dock.right).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.escapedChildren).toEqual([]);
    if (!allowVerticalScroll) {
        expect(layout.dock.top).toBeGreaterThanOrEqual(0);
        expect(layout.dock.bottom).toBeLessThanOrEqual(layout.viewportHeight);
        expect(layout.documentHeight).toBeLessThanOrEqual(layout.viewportHeight);
        expect(layout.bodyHeight).toBeLessThanOrEqual(layout.viewportHeight);
    }
    return layout;
}

test('authentication family fits a 1280x720 viewport without page scrolling', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });

    await page.goto('/login');
    await expect(page.locator('#localLoginForm')).toBeVisible();
    await expectAuthContained(page);

    await page.goto('/register');
    await expect(page.locator('#registerForm')).toBeVisible();
    await expectAuthContained(page);

    await login(page);
    await page.goto('/change-password');
    await expect(page.locator('#changePasswordForm')).toBeVisible();
    await expectAuthContained(page);
});

test('auth workbench keeps a concentrated form below branding on ultrawide screens', async ({ page }) => {
    await page.setViewportSize({ width: 3440, height: 1440 });
    await page.goto('/login');

    const layout = await expectAuthContained(page);
    expect(layout.dock.width).toBeGreaterThanOrEqual(500);
    expect(layout.dock.width).toBeLessThanOrEqual(540);
    expect(layout.dock.height).toBeLessThanOrEqual(800);
    expect(layout.context).not.toBeNull();
    expect(layout.form).not.toBeNull();
    expect(layout.context.bottom).toBeLessThanOrEqual(layout.form.top + 1);
    expect(layout.context.width).toBeGreaterThanOrEqual(layout.dock.width * 0.95);
    expect(layout.form.width).toBeGreaterThanOrEqual(layout.dock.width * 0.95);
    await expect(page.locator('.auth-product-logo')).toBeVisible();
    await expect(page.locator('.auth-product-version')).toHaveCount(0);
    await expect(page.locator('[data-auth-mode="password"]')).toBeVisible();
    await expect(page.locator('[data-auth-mode="passkey"]')).toBeVisible();
    await expect(page.locator('[data-auth-mode="oidc"]')).toBeVisible();
});

test('mobile login keeps every sign-in method and the primary action in the first viewport', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });

    await page.goto('/login');
    await expectAuthContained(page);
    await expect(page.locator('.auth-product-logo')).toBeVisible();
    await expect(page.locator('.auth-context-copy')).toBeHidden();
    const signInMethods = page.locator('.auth-method-option');
    await expect(signInMethods).toHaveCount(3);
    for (const method of await signInMethods.all()) {
        await expect(method).toBeVisible();
    }
    await expect(page.locator('#localLoginForm .btn-primary')).toBeVisible();

    await page.goto('/register');
    await expectAuthContained(page, { allowVerticalScroll: true });
});

test('admin remains horizontally contained on a 390px viewport', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await login(page);
    await page.goto('/admin');

    const layout = await page.evaluate(() => {
        const main = document.querySelector('.admin-main').getBoundingClientRect();
        return {
            viewportWidth: window.innerWidth,
            documentWidth: document.documentElement.scrollWidth,
            bodyWidth: document.body.scrollWidth,
            mainLeft: main.left,
            mainRight: main.right,
        };
    });

    expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.bodyWidth).toBeLessThanOrEqual(layout.viewportWidth);
    expect(layout.mainLeft).toBeGreaterThanOrEqual(0);
    expect(layout.mainRight).toBeLessThanOrEqual(layout.viewportWidth);
});

test('admin audit logs remain mouse-scrollable in a short desktop viewport', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 320 });
    await login(page);
    await page.goto('/admin');
    await page.locator('.admin-tab[data-tab="audit"]').click();
    await expect(page.locator('#adminAuditBody tr')).not.toHaveCount(0);

    const main = page.locator('.admin-main');
    const layout = await main.evaluate(element => ({
        clientHeight: element.clientHeight,
        scrollHeight: element.scrollHeight,
        overflowY: getComputedStyle(element).overflowY,
    }));

    expect(layout.scrollHeight).toBeGreaterThan(layout.clientHeight);
    expect(['auto', 'scroll']).toContain(layout.overflowY);

    await main.hover();
    await page.mouse.wheel(0, 600);
    await expect.poll(() => main.evaluate(element => element.scrollTop)).toBeGreaterThan(0);
});

test('admin security actions and empty host trust use user-facing copy', async ({ page }) => {
    await login(page);
    await page.goto('/admin');

    await expect(page.locator('button[data-act="recovery"]').first()).toHaveText('Recovery');
    await openSettings(page, 'host-trust');
    await expect(page.locator('#globalHostKeyList')).toContainText(
        'No global host keys stored.'
    );
    await expect(page.locator('#globalHostKeyList td')).toHaveAttribute('colspan', '5');
});

test('new login, security, and admin controls honor the stored locale', async ({ page }) => {
    await page.goto('/login');
    await page.evaluate(() => localStorage.setItem('language', 'de'));
    await page.reload();

    await expect(page.locator('#passkeyLoginBtn')).toContainText('Mit Passkey anmelden');
    await expect(page.locator('#oidcLoginBtn')).toContainText('Mit Identitätsanbieter anmelden');
    await expect(page.locator('#recoveryLoginBtn')).toHaveCount(0);

    await login(page);
    await page.goto('/security');
    await expect(page.getByRole('link', { name: 'Zurück zum Terminal' })).toBeVisible();

    await page.locator('[data-account-section="ssh-host-trust"]').click();
    await expect(page.locator('#hostKeyRefresh')).toHaveText('Aktualisieren');

    await openSettings(page, 'factors');
    await expect(page.locator('#passkeyAddBtn')).toHaveText('Passkey hinzufügen');

    await openSettings(page, 'recovery');
    await expect(page.locator('#recoveryGenerateBtn')).toHaveText(
        'Wiederherstellungscodes erstellen'
    );

    await openSettings(page, 'factors');
    await page.locator('#passkeyAddBtn').click();
    await expect(page.locator('#securityConfirmationTitle')).toHaveText(
        'Sicherheitsaktion bestätigen'
    );
    await expect(page.locator('#securityConfirmationSubmit')).toHaveText('Weiter');
    await page.locator('#securityConfirmationCancel').click();

    await page.goto('/admin');
    await openSettings(page, 'retention');
    await expect(page.locator('label[for="auditRetention"]')).toContainText(
        'Audit-Aufbewahrungssicherungen'
    );
    await openSettings(page, 'host-trust');
    await expect(page.locator('#globalHostKeyRefresh')).toContainText('Aktualisieren');
    await expect(page.locator('#globalHostKeyList')).toContainText(
        'Keine globalen Host-Schlüssel gespeichert.'
    );
});


test('German sign-in methods remain readable on a short desktop', async ({page}) => {
    await page.setViewportSize({width: 1280, height: 720});
    await page.addInitScript(() => localStorage.setItem('language', 'de'));
    await page.goto('/login');
    await expectAuthContained(page);
    const labels = await page.locator('.auth-method-option strong').evaluateAll(elements =>
        elements.map(element => ({width: element.clientWidth, scroll: element.scrollWidth})),
    );
    for (const label of labels) expect(label.scroll).toBeLessThanOrEqual(label.width + 1);
});

test('notifications leave the header controls usable', async ({ page }) => {
    await login(page, 'e2e_admin', { workspace: false });
    for (const width of [1440, 900]) {
        await page.setViewportSize({ width, height: 800 });
        await page.evaluate(() => window.showNotification({ message: 'Saved', type: 'success', persistent: true }));
        const notification = page.locator('.notification-container .notification').last();
        await expect(notification).toBeVisible();
        const header = await page.locator('header.header').boundingBox();
        const box = await notification.boundingBox();
        expect(box.y).toBeGreaterThanOrEqual(header.y + header.height);
        await page.evaluate(() => document.querySelectorAll('.notification-container .notification').forEach(item => item.remove()));
    }
});

test('stored keys keep a readable name next to the open upload form', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await login(page);
    await page.evaluate(() => window.openConnectionAssetManager('keys'));
    await page.locator('#keyResourceNew').click();
    await expect(page.locator('#keyNameInput')).toBeVisible();
    const name = page.locator('#keysList .key-info strong').first();
    for (const width of [1100, 1300, 1450, 1650]) {
        await page.setViewportSize({ width, height: 900 });
        // The name gets the row beside the icon; the actions stand below it.
        await expect.poll(() => name.evaluate(element => {
            const row = element.closest('.key-item');
            return element.closest('.key-info').getBoundingClientRect().width / (row.clientWidth - 32 - 36);
        })).toBeGreaterThan(0.95);
    }
});

test('the infrastructure panel leaves no empty column at medium widths', async ({ page }) => {
    await login(page, 'e2e_admin', { workspace: false });
    for (const width of [1024, 1180]) {
        await page.setViewportSize({ width, height: 900 });
        await expect(page.locator('#odBoard [data-panel="topology"]')).toBeVisible();
        // Every panel beside the infrastructure map together reaches the
        // right edge of the board.
        const gap = await page.locator('#odBoard').evaluate(board => {
            const topology = board.querySelector(':scope > [data-panel="topology"]').getBoundingClientRect();
            const band = [...board.children].map(panel => panel.getBoundingClientRect())
                .filter(box => box.width > 0 && box.top < topology.bottom - 1 && box.bottom > topology.top + 1);
            return Math.round(board.getBoundingClientRect().right - Math.max(...band.map(box => box.right)));
        });
        expect(gap).toBeLessThanOrEqual(2);
    }
});

test('the settings center stays centred and readable on ultrawide screens', async ({ page }) => {
    await login(page, 'e2e_admin', { workspace: false });
    await page.goto('/security');
    const content = page.locator('.settings-center-content');
    const measure = () => content.evaluate(element => {
        const box = element.getBoundingClientRect();
        const space = element.parentElement.getBoundingClientRect();
        const navigation = document.querySelector('.settings-center-navigation').getBoundingClientRect();
        return { width: box.width, left: box.left - navigation.right, right: space.right - box.right };
    });
    await page.setViewportSize({ width: 3440, height: 1440 });
    const wide = await measure();
    expect(wide.width).toBeLessThanOrEqual(1960);
    // The scrollbar takes its width on one side.
    expect(Math.abs(wide.left - wide.right)).toBeLessThanOrEqual(16);
    // A 27 inch screen keeps the whole width.
    await page.setViewportSize({ width: 2560, height: 1440 });
    const usual = await measure();
    expect(usual.width).toBeGreaterThan(1960);
    expect(usual.left + usual.right).toBeLessThanOrEqual(16);
});

test('button icons are centred on their label', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await login(page);
    const offset = locator => locator.evaluate(button => {
        const icon = button.querySelector(':scope > .material-icons').getBoundingClientRect();
        const label = button.querySelector(':scope > span:not(.material-icons)').getBoundingClientRect();
        return Math.abs((icon.top + icon.height / 2) - (label.top + label.height / 2));
    });
    await page.evaluate(() => window.openConnectionAssetManager('keys'));
    await page.locator('#keyResourceNew').click();
    expect(await offset(page.locator('#keyUploadForm button[type="submit"]'))).toBeLessThanOrEqual(1);
    await page.locator('#fileTransferBtn').click();
    expect(await offset(page.locator('.fm-empty-source-cta').first())).toBeLessThanOrEqual(1);
});
