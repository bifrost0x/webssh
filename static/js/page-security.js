// Loaded first on every page. It holds the one place where the pages turn
// text into markup or name a script to load, and it reports what the
// browser refused under the Content-Security-Policy to the audit log.
(function () {
    'use strict';
    // Where the policy requires Trusted Types, the browser refuses every
    // markup or script sink that did not pass these rules, so nothing else
    // on the page can write markup.
    const staticRoot = new URL('..', document.currentScript.src).href;
    const rules = {
        // Call sites escape what they insert; the policy limits who may insert.
        createHTML: html => html,
        createScriptURL(url) {
            const resolved = new URL(url, document.baseURI).href;
            if (!resolved.startsWith(staticRoot)) throw new TypeError('Scripts load from the static files only.');
            return resolved;
        },
    };
    const policy = window.trustedTypes?.createPolicy('webssh', rules) || rules;
    window.trustedHTML = html => policy.createHTML(String(html));
    window.trustedScriptURL = url => policy.createScriptURL(String(url));

    // Browser extensions run into the policy too; their attempts say nothing
    // about WebSSH.
    const foreign = /^(chrome|moz|safari|safari-web)-extension:|^webkit-masked-url:/;
    const maxReports = 5;
    const seen = new Set();
    document.addEventListener('securitypolicyviolation', event => {
        const report = {
            mode: event.disposition === 'report' ? 'report' : 'enforce',
            directive: String(event.effectiveDirective || ''),
            blocked: String(event.blockedURI || '').slice(0, 200),
            source: String(event.sourceFile || '').slice(0, 200),
            line: Number(event.lineNumber) || 0,
            page: location.pathname.slice(0, 200),
        };
        const key = JSON.stringify(report);
        if (foreign.test(report.blocked) || foreign.test(report.source) || seen.has(key) || seen.size >= maxReports) return;
        seen.add(key);
        // Only a signed-in page is recorded; the answer does not matter here.
        window.WebSSHHttp?.send('/api/account/policy-violations', {body: report, keepalive: true}).catch(() => {});
    });
})();
