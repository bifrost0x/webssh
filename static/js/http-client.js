// Same-origin requests of the page scripts to the server's JSON API.
// send() resolves the path below the application root, sends the CSRF token
// of the page and encodes a plain object body as JSON; it resolves with the
// Response, so each caller keeps its own reading of failures. Absolute and
// protocol-relative URLs are refused: the CSRF token never leaves the origin.
(function(root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.WebSSHHttp = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const meta = (doc, name) => doc?.querySelector?.(`meta[name="${name}"]`)?.content || '';

    // The application root without a trailing slash: "" or "/prefix".
    function appRoot(doc = globalThis.document) {
        return meta(doc, 'app-root').replace(/\/+$/, '');
    }

    function csrfToken(doc = globalThis.document) {
        return meta(doc, 'csrf-token');
    }

    const isPlainObject = value => value !== null && typeof value === 'object'
        && (Object.getPrototypeOf(value) === Object.prototype || Array.isArray(value));

    function send(path, {method, body, headers, document: doc = globalThis.document, fetch: fetchImpl = globalThis.fetch, ...options} = {}) {
        if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || path.includes('\\')) {
            throw new TypeError('A request path starts with a single "/" below the application root.');
        }
        const json = isPlainObject(body);
        const init = {
            ...options,
            method: method || (body === undefined ? 'GET' : 'POST'),
            credentials: 'same-origin',
            headers: {
                Accept: 'application/json',
                ...(json ? {'Content-Type': 'application/json'} : {}),
                ...headers,
                'X-CSRFToken': csrfToken(doc),
            },
        };
        if (body !== undefined) init.body = json ? JSON.stringify(body) : body;
        return fetchImpl(appRoot(doc) + path, init);
    }

    // The parsed JSON body, or null when the response has none (a gateway
    // error page, an empty answer).
    async function json(response) {
        try {
            return await response.json();
        } catch {
            return null;
        }
    }

    return Object.freeze({appRoot, csrfToken, json, send});
}));
