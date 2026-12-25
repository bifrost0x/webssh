/* Building blocks of the detail views beside the host and command lists. */
(function (root) {
    'use strict';
    const node = (tag, className, text) => {
        const element = root.document.createElement(tag);
        if (className) element.className = className;
        if (text !== undefined && text !== null) element.textContent = text;
        return element;
    };
    const icon = (name, className = '') => {
        const element = node('span', `material-icons ${className}`.trim(), name);
        element.setAttribute('aria-hidden', 'true');
        return element;
    };
    function button(glyph, label, className, onClick) {
        const element = node('button', className);
        element.type = 'button';
        element.append(icon(glyph), node('span', '', label));
        if (onClick) element.addEventListener('click', onClick);
        return element;
    }
    function iconButton(glyph, label, onClick, className = 'btn-icon') {
        const element = button(glyph, '', className, onClick);
        element.lastChild.remove();
        element.setAttribute('aria-label', label);
        element.title = label;
        return element;
    }
    function block(name, glyph, title, ...content) {
        const section = node('section', 'detail-block');
        section.dataset.block = name;
        const heading = node('h3');
        heading.append(icon(glyph), node('span', '', title));
        section.append(heading, ...content);
        return section;
    }
    /** Rows of [label, text or element, warning?]; rows without a value are left out. */
    function facts(rows) {
        const list = node('dl', 'detail-facts');
        rows.filter(([, value]) => value).forEach(([label, value, warning]) => {
            const cell = node('dd', warning ? 'is-warning' : '');
            cell.append(value);
            list.append(node('dt', '', label), cell);
        });
        return list;
    }
    function chips(label, values, className = '') {
        const list = node('ul', `detail-chips ${className}`.trim());
        list.setAttribute('aria-label', label);
        values.forEach(value => {
            const item = node('li', '', typeof value === 'string' ? value : null);
            if (typeof value !== 'string') item.append(...value);
            list.append(item);
        });
        return list;
    }
    async function copy(text) {
        const t = (key, fallback) => root.i18n?.t(key, fallback) ?? fallback;
        try {
            await root.TerminalManager.writeTextToClipboard(text);
            root.showNotification?.(t('toast.copied', 'Copied to clipboard'), 'success');
        } catch {
            root.showNotification?.(t('toast.clipboardDenied', 'Clipboard access denied'), 'error');
        }
    }
    /** Closes the details; on a narrow screen it reads as the way back to the list. */
    function closeButton(onClick) {
        const t = (key, fallback) => root.i18n?.t(key, fallback) ?? fallback;
        const element = button('arrow_back', t('common.backToList', 'Back to list'), 'btn btn-secondary detail-back', onClick);
        element.append(icon('close', 'detail-back-close'));
        element.title = t('common.backToList', 'Back to list');
        return element;
    }
    /** The hosts that depend on a jump host, proxy, key or password. */
    function usedBy(profiles) {
        const t = (key, fallback) => root.i18n?.t(key, fallback) ?? fallback;
        const element = node('div', 'used-by');
        element.append(node('span', 'used-by-label', t('commandDetails.usedIn', 'Used in')));
        if (!profiles.length) element.append(node('span', 'detail-hint', t('assets.unused', 'Not used by any host')));
        else element.append(chips(t('commandDetails.usedIn', 'Used in'), [...profiles.slice(0, 6).map(profile => profile.name),
            ...(profiles.length > 6 ? [`+${profiles.length - 6}`] : [])]));
        return element;
    }
    root.DetailView = {node, icon, button, iconButton, closeButton, usedBy, block, facts, chips, copy};
}(window));
