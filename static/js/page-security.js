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
    // about WebSSH. Browsers name some of them by the scheme alone.
    const foreign = /^((chrome|moz|safari|safari-web)-extension|webkit-masked-url)(:|$)/;
    // An address without its query and fragment, which can hold secrets.
    const place = address => String(address || '').split(/[?#]/)[0].slice(0, 200);
    const maxReports = 5;
    const seen = new Set();
    document.addEventListener('securitypolicyviolation', event => {
        const report = {
            mode: event.disposition === 'report' ? 'report' : 'enforce',
            directive: String(event.effectiveDirective || ''),
            blocked: place(event.blockedURI),
            source: place(event.sourceFile),
            line: Number(event.lineNumber) || 0,
            page: place(location.pathname),
        };
        const key = JSON.stringify(report);
        if (foreign.test(report.blocked) || foreign.test(report.source) || seen.has(key) || seen.size >= maxReports) return;
        seen.add(key);
        // The server records it for a signed-in user and refuses it otherwise.
        const send = () => window.WebSSHHttp?.send('/api/account/policy-violations', {body: report, keepalive: true}).catch(() => {});
        // While the page loads, http-client.js may still be missing.
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', send, {once: true});
        else send();
    });
})();
