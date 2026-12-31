const assert = require('node:assert/strict');
const test = require('node:test');
const {files, read} = require('./support/source-text.js');

const {LOCALES, localeTable} = require('./i18n-locales.js');

const texts = locale => new Map(Object.entries(localeTable()[locale]).filter(([key]) => /^(?:serviceMap\.|admin\.serviceMap)/.test(key)));

test('the map claims nothing a reading of the server cannot show', () => {
    // Reachability from the internet, answers over time and a clean bill of
    // health are beyond a single look from inside.
    const claims = {
        de: /aus dem Internet|von außen|antwortet nicht|alles in Ordnung|alles gut|Verlängerung fehlgeschlagen/i,
        en: /from the internet|from outside|does not respond|not responding|all good|everything is fine|all clear|renewal failed/i,
        es: /desde internet|desde fuera|no responde|todo (?:está )?(?:bien|correcto|en orden)|renovación ha fallado|falló la renovación/i,
        fr: /depuis internet|de l’extérieur|de l'extérieur|ne répond pas|tout va bien|tout est en ordre|échec du renouvellement|renouvellement a échoué/i,
        vi: /từ internet|từ bên ngoài|không phản hồi|mọi thứ đều ổn|gia hạn thất bại/i,
        zh: /从互联网|从外部|没有响应|无响应|一切正常|续期失败/,
    };
    for (const locale of LOCALES) {
        const found = texts(locale);
        assert.ok(found.size > 150, `${locale}: ${found.size}`);
        for (const [key, text] of found) assert.doesNotMatch(text, claims[locale], `${locale} ${key}`);
    }
});

test('no text tells anyone to join the docker group', () => {
    for (const locale of LOCALES) for (const [key, text] of texts(locale)) assert.doesNotMatch(text, /usermod|gpasswd|adduser/i, `${locale} ${key}`);
});

test('every line and colour of the legend has its words', () => {
    // These keys are not looked up literally, so the search for missing keys does not see them.
    const entries = [...read('static/js/service-map-view.js').matchAll(/\['([\w]+)', '([\w.]+)', '[^']+'\]/g)].map(([, , key]) => key);
    assert.ok(entries.length >= 10, `${entries.length} entries`);
    for (const locale of LOCALES) for (const key of entries) assert.ok(texts(locale).has(`serviceMap.${key}`), `${locale} ${key}`);
});

test('every code of the server has its words', () => {
    const go = files('internal/hostops/servicemap', '.go').filter(name => !name.endsWith('_test.go')).map(read).join('\n');
    const table = texts('en');
    const codes = {
        finding: [...go.matchAll(/Finding\{Code:\s*"(\w+)"/g)],
        reason: [...go.matchAll(/Reason:\s*"(\w+)"|\.Reason(?:, \w+)? = "(\w+)"/g)],
        note: [...go.matchAll(/Note\{Code:\s*"(\w+)"/g)],
    };
    for (const [kind, matches] of Object.entries(codes)) {
        const names = new Set(matches.map(([, a, b]) => a || b));
        assert.ok(names.size > 1, kind);
        for (const name of names) assert.ok(table.has(`serviceMap.${kind}.${name}`), `${kind}.${name}`);
    }
    const service = read('internal/hostops/service_map.go');
    for (const [, reason] of service.matchAll(/no\("(\w+)"\)/g)) assert.ok(table.has(`serviceMap.fail.${reason}`), reason);
});

test('host data never becomes markup', () => {
    for (const name of ['service-map.js', 'service-map-view.js', 'service-map-text.js']) {
        assert.doesNotMatch(read(`static/js/${name}`), /innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage/, name);
    }
});
