const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const ASSET_DIRECTORY = path.join(ROOT, 'assets');
const TRANSIENT_CAPTURE_DIRECTORY = path.join(ROOT, '.test-run.tmp', 'captures');

// Only captures consumed by a public repository surface belong in assets/.
const PUBLISHED_CAPTURE_ASSETS = new Set([
    'automation.png',
    'city-map.png',
    'dashboard.png',
    'dashboard-customize.png',
    'host-discovery.png',
    'hosts.png',
    'commandlibrary.png',
    'command-set-builder.png',
    'file-edit-review.png',
    'files-hosts.png',
    'mobile-workspace.png',
    'multi-session.png',
    'security-center.png',
    'session-workspace.png',
    'sftp-workspace.png',
    'theme-editor.png',
    'workspace-overview.png',
]);

// Every published capture shows the same theme, so the README reads as one product.
const CAPTURE_THEME = 'volt';

/** Switch the page to the capture theme and let its scene and fonts settle. */
async function applyCaptureTheme(page) {
    const changed = await page.evaluate(theme => {
        const changed = document.body.dataset.theme !== theme;
        window.ThemePreference?.store?.(theme);
        document.body.dataset.theme = theme;
        window.TerminalManager?.applyThemeToAll?.();
        return changed;
    }, CAPTURE_THEME);
    await page.evaluate(() => document.fonts?.ready);
    if (changed) await page.waitForTimeout(700);
}

function captureOutputPath(filename) {
    if (typeof filename !== 'string'
        || path.basename(filename) !== filename
        || !filename.endsWith('.png')) {
        throw new TypeError('Capture filename must be a plain PNG filename');
    }
    const directory = PUBLISHED_CAPTURE_ASSETS.has(filename)
        ? ASSET_DIRECTORY
        : TRANSIENT_CAPTURE_DIRECTORY;
    fs.mkdirSync(directory, { recursive: true });
    return path.join(directory, filename);
}

module.exports = {
    CAPTURE_THEME,
    PUBLISHED_CAPTURE_ASSETS,
    applyCaptureTheme,
    captureOutputPath,
};
