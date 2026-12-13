// The vendored highlight style is dark. In the light themes every token and
// line number of a file preview keeps a contrast of at least 4.5:1, and the plain text does in
// every theme. The dark themes keep the vendored token colours.
const { test, expect } = require('playwright/test');
const { login, reviewScreenshot } = require('./helpers');

const LIGHT_THEMES = new Set(['paper', 'letterpress']);
const THEMES = ['glass', 'werkbank', 'retro', 'solar', 'paper', 'noir', 'arctic-ice', 'rose-gold',
    'cyberpunk-neon', 'emerald-matrix', 'obsidian', 'volt', 'letterpress'];

const SAMPLE = [
    '// line comment',
    'const answer = 42;',
    'function greet(name) {',
    '    return `hello ${name}`.replace(/l+/g, "L");',
    '}',
    'class Store extends Map {}',
    'line1',
].join('\n');

function lowestContrast() {
    const parse = value => {
        const [r, g, b, a = 1] = value.match(/[\d.]+/g).map(Number);
        return { r, g, b, a };
    };
    // The background behind an element, with translucent layers composed
    // over the ones below them.
    const backdrop = element => {
        const layers = [];
        for (let node = element; node; node = node.parentElement) {
            const colour = parse(getComputedStyle(node).backgroundColor);
            if (colour.a > 0) layers.push(colour);
            if (colour.a >= 1) break;
        }
        let base = { r: 255, g: 255, b: 255 };
        for (const layer of layers.reverse()) {
            base = {
                r: layer.r * layer.a + base.r * (1 - layer.a),
                g: layer.g * layer.a + base.g * (1 - layer.a),
                b: layer.b * layer.a + base.b * (1 - layer.a),
            };
        }
        return base;
    };
    const luminance = ({ r, g, b }) => [r, g, b]
        .map(v => v / 255)
        .map(v => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
        .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
    const code = document.getElementById('previewCode');
    let lowest = { ratio: Infinity };
    let text = Infinity;
    const gutter = document.getElementById('previewLineNumbers');
    for (const element of [code, ...code.querySelectorAll('span'), gutter]) {
        if (![...element.childNodes].some(node => node.nodeType === Node.TEXT_NODE && node.textContent.trim())) continue;
        const [fg, bg] = [luminance(parse(getComputedStyle(element).color)), luminance(backdrop(element))];
        const ratio = (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
        if (element === code) text = ratio;
        if (ratio < lowest.ratio) lowest = { ratio, token: element === gutter ? 'line numbers' : element.className || 'text', text: element.textContent };
    }
    return { lowest, text };
}

test('preview text keeps 4.5:1 contrast in every theme', async ({ page }, testInfo) => {
    await login(page);
    await page.evaluate(sample => {
        window.ModalManager.open(window.FilePreview.modal);
        window.FilePreview.showContent(sample, 'sample.js', false, sample.length, sample.length);
    }, SAMPLE);
    await expect(page.locator('#filePreviewModal')).toBeVisible();
    await expect(page.locator('#previewCode')).toHaveClass(/hljs/);
    await expect(page.locator('#previewCode .hljs-comment')).toHaveCount(1);
    for (const theme of THEMES) {
        await page.evaluate(t => { document.body.dataset.theme = t; }, theme);
        const { lowest, text } = await page.evaluate(lowestContrast);
        expect(text, `${theme}: plain text`).toBeGreaterThanOrEqual(4.5);
        if (LIGHT_THEMES.has(theme)) {
            expect(lowest.ratio, `${theme}: ${lowest.token} "${lowest.text}"`).toBeGreaterThanOrEqual(4.5);
        }
        await reviewScreenshot(page.locator('#filePreviewModal .preview-content'), { path: testInfo.outputPath(`preview-${theme}.png`), animations: 'disabled' });
    }
});
