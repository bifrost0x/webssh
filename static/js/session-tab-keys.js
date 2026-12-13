/* Keyboard access to the session tabs. The tab row is a tablist with one
   focusable tab (the active one, or the one the arrow keys moved to). Enter
   or Space opens a tab like a click; Delete, F2 and F5 run the tab's close,
   rename and reconnect actions, the same controls the mouse uses. */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    if (root && root.document) {
        root.SessionTabKeys = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const ACTIONS = {Delete: '.tab-close', F2: '.tab-edit', F5: '.tab-reconnect'};

    function tabsOf(list) {
        return Array.from(list.children).filter(item => item.classList.contains('session-tab'));
    }

    // Which tab a key moves focus to, or null for a key that does not move it.
    function moveTarget(key, index, count) {
        if (!count) return null;
        if (key === 'ArrowRight') return (index + 1) % count;
        if (key === 'ArrowLeft') return (index - 1 + count) % count;
        if (key === 'Home') return 0;
        if (key === 'End') return count - 1;
        return null;
    }

    function shortcutsOf(tab) {
        return Object.entries(ACTIONS)
            .filter(([, selector]) => tab.querySelector(selector))
            .map(([key]) => key)
            .join(' ');
    }

    // Roles, selection and the single tab stop follow the tabs the session
    // manager renders. focused keeps the tab stop on the tab the arrow keys
    // moved to while focus stays in the row.
    function sync(list, focused = null) {
        const tabs = tabsOf(list);
        const stop = (focused && tabs.includes(focused) && focused)
            || tabs.find(tab => tab.classList.contains('active'))
            || tabs[0];
        tabs.forEach(tab => {
            tab.setAttribute('role', 'tab');
            tab.setAttribute('aria-selected', String(tab.classList.contains('active')));
            tab.setAttribute('tabindex', tab === stop ? '0' : '-1');
            const shortcuts = shortcutsOf(tab);
            if (shortcuts) tab.setAttribute('aria-keyshortcuts', shortcuts);
            else tab.removeAttribute('aria-keyshortcuts');
            // A tab holds no tab stop of its own; its actions run by key.
            tab.querySelectorAll('button').forEach(button => button.setAttribute('tabindex', '-1'));
        });
    }

    function install(list) {
        if (!list || list.dataset.tabKeysReady === 'true') return;
        list.dataset.tabKeysReady = 'true';
        list.setAttribute('role', 'tablist');
        list.setAttribute('aria-orientation', 'horizontal');
        const focusedTab = () => {
            const active = list.ownerDocument.activeElement;
            return active?.parentElement === list && active.classList.contains('session-tab') ? active : null;
        };
        list.addEventListener('keydown', event => {
            const tab = event.target;
            if (tab?.parentElement !== list || !tab.classList.contains('session-tab')) return;
            if (event.ctrlKey || event.altKey || event.metaKey) return;
            const tabs = tabsOf(list);
            const next = moveTarget(event.key, tabs.indexOf(tab), tabs.length);
            let handled = true;
            if (next !== null) {
                sync(list, tabs[next]);
                tabs[next].focus();
                tabs[next].scrollIntoView?.({block: 'nearest', inline: 'nearest'});
            } else if (event.key === 'Enter' || event.key === ' ') {
                // A held key would go on into the terminal the tab opens.
                if (!event.repeat) tab.click();
            } else if (ACTIONS[event.key] && tab.querySelector(ACTIONS[event.key])) {
                tab.querySelector(ACTIONS[event.key]).click();
            } else {
                handled = false;
            }
            if (handled) {
                event.preventDefault();
                event.stopPropagation();
            }
        });
        // Leaving the row hands the tab stop back to the active tab.
        list.addEventListener('focusout', event => {
            if (!list.contains(event.relatedTarget)) sync(list);
        });
        const Observer = list.ownerDocument.defaultView?.MutationObserver;
        if (Observer) {
            new Observer(() => sync(list, focusedTab())).observe(list, {
                childList: true, subtree: true, attributes: true, attributeFilter: ['class'],
            });
        }
        sync(list);
    }

    return {install, sync, moveTarget};
}));
