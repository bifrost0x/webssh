// Colours of the built-in themes: readable text, terminal colours and states
// that can be told apart, and chart series that match their labels.
const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, THEMES} = require('./helpers');
const {seedLinuxSession} = require('./session-workspace-fixture');

test.use({contextOptions: {reducedMotion: 'reduce'}});
test.afterEach(async ({page}) => assertNoExternalRequests(page));

const HUES = ['red', 'green', 'yellow', 'blue', 'magenta', 'cyan'];

const linear = value => (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
const luminance = ([r, g, b]) => 0.2126 * linear(r / 255) + 0.7152 * linear(g / 255) + 0.0722 * linear(b / 255);
function contrast(one, two) {
    const [dark, light] = [luminance(one), luminance(two)].sort((a, b) => a - b);
    return (light + 0.05) / (dark + 0.05);
}
// Distance in OKLab, times 100. Two colours under about 5 look the same in small text.
function distance(one, two) {
    const [a, b] = [one, two].map(color => {
        const [r, g, bl] = color.map(value => linear(value / 255));
        const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * bl);
        const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * bl);
        const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * bl);
        return [0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s,
            1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s,
            0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s];
    });
    return 100 * Math.hypot(...a.map((value, index) => value - b[index]));
}

// The painted colour of each variable on the surface of the theme.
async function colours(page, theme, names) {
    return page.evaluate(([value, variables]) => {
        document.body.dataset.theme = value;
        const context = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
        const probe = document.body.appendChild(document.createElement('i'));
        probe.style.transition = 'none';
        const computed = variable => {
            probe.style.color = `var(${variable})`;
            return getComputedStyle(probe).color;
        };
        const result = Object.fromEntries(variables.map(variable => {
            for (const fill of [computed('--ws2-surface'), computed(variable)]) {
                context.fillStyle = fill;
                context.fillRect(0, 0, 1, 1);
            }
            return [variable, [...context.getImageData(0, 0, 1, 1).data].slice(0, 3)];
        }));
        probe.remove();
        return result;
    }, [theme, names]);
}

// The text colour of an element and the first background behind it.
const painted = locator => locator.evaluate(element => {
    const context = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
    let behind = element;
    while (behind.parentElement && getComputedStyle(behind).backgroundColor === 'rgba(0, 0, 0, 0)') behind = behind.parentElement;
    return [getComputedStyle(element).color, getComputedStyle(behind).backgroundColor].map(color => {
        context.fillStyle = color;
        context.fillRect(0, 0, 1, 1);
        return [...context.getImageData(0, 0, 1, 1).data].slice(0, 3);
    });
});

test('every theme keeps text readable and states distinct', async ({page}) => {
    await login(page);
    const states = ['--ws2-success', '--ws2-warning', '--ws2-danger'];
    const series = ['--ui-cpu', '--ui-memory', '--ui-disk', '--ui-received', '--ui-load'];
    const texts = ['--ws2-text', '--ws2-text-secondary', '--ws2-text-muted', '--ws2-accent', ...states];
    for (const theme of THEMES) {
        const color = await colours(page, theme, [...texts, ...series, '--ws2-surface', '--ws2-raised']);
        for (const name of texts) {
            expect.soft(contrast(color[name], color['--ws2-raised']), `${theme}: ${name} under the pointer`).toBeGreaterThanOrEqual(4.5);
        }
        for (const name of series) {
            expect.soft(contrast(color[name], color['--ws2-surface']), `${theme}: ${name}`).toBeGreaterThanOrEqual(4.5);
        }
        for (const name of states) {
            expect.soft(distance(color[name], color['--ws2-accent']), `${theme}: ${name} and the accent`).toBeGreaterThanOrEqual(5);
        }
    }
});

test('the status and chart colours come from the palette of each theme', async ({page}) => {
    await login(page);
    const hues = [1, 2, 3, 4, 5].map(index => `--ui-hue-${index}`);
    const ready = new Set();
    for (const theme of THEMES) {
        const color = await colours(page, theme, [...hues, '--ui-ready', '--ws2-warning', '--ws2-danger', '--ws2-surface', '--ws2-raised']);
        expect(color['--ui-ready'], `${theme}: ready`).toEqual(color['--ui-hue-1']);
        ready.add(String(color['--ui-ready']));
        for (const name of hues) {
            for (const surface of ['--ws2-surface', '--ws2-raised']) {
                expect.soft(contrast(color[name], color[surface]), `${theme}: ${name} on ${surface}`).toBeGreaterThanOrEqual(4.5);
            }
            for (const state of ['--ws2-warning', '--ws2-danger']) {
                expect.soft(distance(color[name], color[state]), `${theme}: ${name} and ${state}`).toBeGreaterThanOrEqual(5);
            }
        }
    }
    expect(ready.size).toBe(THEMES.length);
});

test('the terminal colours of every theme are readable and distinct', async ({page}) => {
    await login(page);
    for (const theme of THEMES) {
        const names = ['', 'bright-'].flatMap(tone => HUES.map(hue => `--term-${tone}${hue}`));
        const color = await colours(page, theme, [...names, '--term-background', '--term-bright-black']);
        // A theme with a minimum contrast lets the terminal correct its text itself.
        const corrected = await page.evaluate(() => getComputedStyle(document.body).getPropertyValue('--term-minimum-contrast').trim());
        for (const name of corrected ? [] : [...names, '--term-bright-black']) {
            expect.soft(contrast(color[name], color['--term-background']), `${theme}: ${name}`).toBeGreaterThanOrEqual(4.5);
        }
        for (const tone of ['', 'bright-']) {
            HUES.forEach((one, index) => HUES.slice(index + 1).forEach(two => {
                expect.soft(distance(color[`--term-${tone}${one}`], color[`--term-${tone}${two}`]), `${theme}: ${tone}${one} and ${tone}${two}`).toBeGreaterThanOrEqual(7.5);
            }));
        }
    }
});

test('Connect on a host card stays readable under the pointer', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.addStyleTag({content: '* { transition: none !important; }'});
    const button = page.locator('.od-host .od-connect').first();
    await button.scrollIntoViewIfNeeded();
    await button.hover();
    for (const theme of THEMES) {
        await page.evaluate(value => { document.body.dataset.theme = value; }, theme);
        const [text, background] = await painted(button);
        expect.soft(contrast(text, background), theme).toBeGreaterThanOrEqual(4.5);
    }
});

test('the phone menu and the keyboard button are readable', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await login(page);
    await seedLinuxSession(page);
    await page.addStyleTag({content: '* { transition: none !important; }'});
    const check = async (locator, minimum) => {
        await expect(locator).toBeVisible();
        for (const theme of THEMES) {
            await page.evaluate(value => { document.body.dataset.theme = value; }, theme);
            const [text, background] = await painted(locator);
            expect.soft(contrast(text, background), `${theme}: ${locator}`).toBeGreaterThanOrEqual(minimum);
        }
    };
    await check(page.locator('#mobileCommandToggle .material-icons'), 3);
    await page.locator('#mobileMoreBtn').click();
    await check(page.locator('#mobileDocsAction .material-icons'), 3);
    await check(page.locator('#mobileDocsAction span:not(.material-icons)'), 4.5);
    await check(page.locator('#accountBtnHeader .account-name'), 4.5);
});

test('diagnostics metrics use their chart colour until they need attention', async ({page}) => {
    await login(page);
    await seedLinuxSession(page);
    await page.locator('#contextDiagnosticsTab').click();
    await expect(page.locator('#sessionDiagnosticsCpuMetric')).toBeVisible({timeout: 10000});
    const result = await page.evaluate(() => ['Cpu', 'Memory', 'Disk', 'Load'].map(name => {
        const metric = document.getElementById(`sessionDiagnostics${name}Metric`);
        const read = (element, variable) => getComputedStyle(element).getPropertyValue(variable).trim();
        metric.classList.remove('warning', 'critical');
        const normal = read(metric, '--resource-color');
        metric.classList.add('critical');
        const critical = read(metric, '--resource-color');
        metric.classList.remove('critical');
        return {name, normal, critical, series: read(document.body, `--ui-${name.toLowerCase()}`), error: read(document.body, '--error-color')};
    }));
    for (const {name, normal, critical, series, error} of result) {
        expect(normal, name).toBe(series);
        expect(critical, `${name} critical`).toBe(error);
    }
    // The history is painted on a canvas, so a new theme has to paint it again.
    const redrawn = await page.evaluate(async () => {
        const draw = SessionDiagnosticsCharts.drawLineChart;
        const themes = [];
        SessionDiagnosticsCharts.drawLineChart = (...parts) => { themes.push(document.body.dataset.theme); draw(...parts); };
        applyTheme('retro');
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        SessionDiagnosticsCharts.drawLineChart = draw;
        return themes;
    });
    expect(redrawn).toContain('retro');
});
