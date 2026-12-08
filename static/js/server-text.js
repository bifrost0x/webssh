/* Translated texts for refusals of the server. Its messages are the English
 * texts of the API; the page finds its own by the reason of a refusal, or by
 * the code where every refusal with it means the same. A refusal without
 * such a text keeps the message of the server. */
(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.WebSSHServerText = api;
})(typeof window !== 'undefined' ? window : globalThis, function (root) {
    'use strict';

    const translate = (key, fallback, values) => root.i18n?.t?.(key, fallback, values) ?? fallback;

    // What still uses a record: names, or objects with a name.
    const usedBy = usages => (Array.isArray(usages) ? usages : [])
        .map(usage => (typeof usage === 'string' ? usage : usage?.name))
        .filter(Boolean).slice(0, 20).join(', ');

    function message(failed, fallback = '') {
        for (const name of [failed?.reason, failed?.code]) {
            if (typeof name !== 'string' || !/^[a-z0-9_]{1,64}$/.test(name)) continue;
            const key = `serverText.${name}`;
            const text = translate(key, '', {...failed, names: usedBy(failed.usages)});
            if (text && text !== key) return text;
        }
        return failed?.error || failed?.message || fallback;
    }

    // Why a password or code prompt is shown again.
    function wrongSecret(method) {
        return method === 'totp'
            ? translate('security.codeNotAccepted', 'Code not accepted. Each code works once: wait for the next one in your app.')
            : translate('security.wrongPassword', 'Wrong password. Check it and try again.');
    }

    return Object.freeze({message, wrongSecret});
});
