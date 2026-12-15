/* The open sessions as cards with their last terminal lines, and the sideways
   swipe that switches between terminals. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.CompactSessions = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const PREVIEW_LINES = 4;
    const PREVIEW_INTERVAL = 2000;

    // The last written lines of a terminal, without the empty rows below them.
    function lastLines(buffer, count = PREVIEW_LINES) {
        if (!buffer) return [];
        const line = index => buffer.getLine(index)?.translateToString(true) || '';
        let end = buffer.baseY + buffer.cursorY;
        while (end >= 0 && !line(end)) end -= 1;
        const lines = [];
        for (let index = Math.max(0, end - count + 1); index <= end; index += 1) lines.push(line(index));
        return lines;
    }

    // 'left' or 'right' for a quick, mostly horizontal movement. The screen edges
    // belong to the back gesture of the browser.
    function swipeDirection({startX, startY, endX, endY, duration, width}) {
        const x = endX - startX;
        if (startX < 24 || startX > width - 24 || duration > 600) return null;
        if (Math.abs(x) < 80 || Math.abs(endY - startY) > Math.abs(x) / 2) return null;
        return x < 0 ? 'left' : 'right';
    }

    function bindSwipe(win, target, onSwipe) {
        let start = null;
        target.addEventListener('pointerdown', event => {
            start = event.pointerType === 'touch' && event.isPrimary
                ? {id: event.pointerId, startX: event.clientX, startY: event.clientY, time: event.timeStamp} : null;
        });
        target.addEventListener('pointercancel', () => { start = null; });
        target.addEventListener('pointerup', event => {
            if (!start || event.pointerId !== start.id) return;
            const direction = swipeDirection({...start, endX: event.clientX, endY: event.clientY,
                duration: event.timeStamp - start.time, width: win.innerWidth});
            start = null;
            if (direction) onSwipe(direction, event);
        });
    }

    // options: window, sessionManager, terminalManager, list, openSession(id), connect().
    function create({window: win, sessionManager, terminalManager, list, openSession, connect}) {
        const doc = win.document;
        const t = (key, fallback) => win.i18n?.t?.(key, fallback) ?? fallback;
        let timer = null;

        const node = (tag, className, text) => {
            const element = doc.createElement(tag);
            if (className) element.className = className;
            if (text !== undefined) element.textContent = text;
            return element;
        };
        const ids = () => sessionManager.getTabOrderedSessionIds().filter(id => sessionManager.getSession(id));
        const preview = id => lastLines(terminalManager?.terminals?.[id]?.buffer?.active).join('\n');

        function statusText(session) {
            return session.connected ? t('workspace.connected', 'Connected') : t('panes.disconnected', 'Disconnected');
        }

        function closeButton(key, label, action) {
            const close = node('button', 'compact-row-action');
            close.type = 'button';
            close.dataset.compactKey = key;
            close.setAttribute('aria-label', label);
            close.addEventListener('click', action);
            const cross = node('span', 'material-icons', 'close');
            cross.setAttribute('aria-hidden', 'true');
            close.append(cross);
            return close;
        }

        function card(id) {
            const session = sessionManager.getSession(id);
            const label = sessionManager.getDisplayLabel(id, session.username, session.host);
            const item = node('li', 'compact-session');
            item.dataset.sessionId = id;
            item.toggleAttribute('data-active', id === sessionManager.getWorkspaceSession());
            item.toggleAttribute('data-live', session.connected === true);
            const open = node('button', 'compact-session-open');
            open.type = 'button';
            open.dataset.compactKey = `session:${id}`;
            open.setAttribute('aria-label', `${t('overviewWorkspace.open', 'Open')} ${label}, ${statusText(session)}`);
            open.addEventListener('click', () => openSession(id));
            const head = node('span', 'compact-session-head');
            const logo = node('span', 'compact-logo');
            logo.setAttribute('aria-hidden', 'true');
            const profile = win.ProfileManager?.profiles?.find(entry => entry.id === session.profileId);
            if (win.HostPlatform) logo.append(win.HostPlatform.renderSession(session, profile, doc));
            head.append(logo, node('strong', '', label), node('small', '', statusText(session)));
            const screen = node('span', 'compact-session-screen', preview(id));
            screen.setAttribute('aria-hidden', 'true');
            open.append(head, screen);
            item.append(open, closeButton(`close:${id}`, `${t('session.close', 'Close session')}: ${label}`,
                () => sessionManager.requestCloseSession(id)));
            bindSwipe(win, item, (direction, event) => {
                if (direction !== 'left') return;
                event.preventDefault();
                sessionManager.requestCloseSession(id);
            });
            return item;
        }

        function pendingCard([requestId, {label}]) {
            const item = node('li', 'compact-session is-pending');
            const head = node('div', 'compact-session-head');
            head.append(node('strong', '', label), node('small', '', t('compact.connecting', 'Connecting…')));
            const cancel = closeButton(`cancel:${requestId}`, `${t('connection.authBannerCancel', 'Cancel connection')}: ${label}`,
                () => win.dispatchEvent(new win.CustomEvent('ssh-connection-cancel-requested', {detail: {requestId}})));
            item.append(head, cancel);
            return item;
        }

        function emptyState() {
            const element = node('li', 'compact-empty');
            const start = node('button', 'btn btn-primary', t('connection.newConnection', 'Quick Connect'));
            start.type = 'button';
            start.addEventListener('click', connect);
            element.append(node('p', '', t('overview.noSessions', 'No sessions in this browser workspace.')), start);
            return element;
        }

        function refreshPreviews() {
            list.querySelectorAll('.compact-session[data-session-id]').forEach(item => {
                const screen = item.querySelector('.compact-session-screen');
                const text = preview(item.dataset.sessionId);
                if (screen.textContent !== text) screen.textContent = text;
            });
        }

        function render() {
            const key = list.contains(doc.activeElement) ? doc.activeElement.dataset.compactKey : null;
            const cards = [...ids().map(card), ...Object.entries(sessionManager.pendingConnections || {}).map(pendingCard)];
            list.replaceChildren(...(cards.length ? cards : [emptyState()]));
            if (key) [...list.querySelectorAll('[data-compact-key]')].find(item => item.dataset.compactKey === key)?.focus({preventScroll: true});
        }

        // The previews follow the terminals only while they can be seen.
        function setVisible(visible) {
            win.clearInterval(timer);
            timer = visible ? win.setInterval(() => { if (!doc.hidden) refreshPreviews(); }, PREVIEW_INTERVAL) : null;
        }

        return {render, setVisible, ids};
    }

    return {lastLines, swipeDirection, bindSwipe, create};
}));
