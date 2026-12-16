/* One place decides which layout a window gets. The styles and the shell read it
   from the page: data-form names it, data-compact marks phones and tablets. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root?.document) root.FormFactor = api.create(root);
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    // The first match wins; everything wider is a desktop.
    const QUERIES = Object.freeze([
        ['phone', '(max-width: 767px), (max-height: 520px) and (pointer: coarse)'],
        ['tablet', '(max-width: 1023px), (max-width: 1439px) and (pointer: coarse)'],
        ['laptop', '(max-width: 1439px)'],
    ]);

    function create(win) {
        const queries = QUERIES.map(([name, query]) => [name, win.matchMedia(query)]);
        const current = () => queries.find(([, query]) => query.matches)?.[0] || 'desktop';
        const isCompact = () => ['phone', 'tablet'].includes(current());
        const page = win.document.documentElement;
        function update() {
            const form = current();
            if (page.dataset.form === form) return;
            page.dataset.form = form;
            page.toggleAttribute('data-compact', isCompact());
            win.dispatchEvent(new win.CustomEvent('form-factor-change', {detail: {form}}));
        }
        queries.forEach(([, query]) => query.addEventListener('change', update));
        // A resize is announced before the queries change, and later listeners need the new layout.
        win.addEventListener('resize', update);
        update();
        return {current, isCompact};
    }

    return {QUERIES, create};
}));
