/* Shared navigation controls preserve the workspace and its optional helpers. */
(() => {
    const button = document.getElementById('toggleHostRail');
    if (!button) return;
    // Workspaces and Files remember their list apart: beside terminals it is
    // closed, beside the files of one host open.
    const preferences = {
        workspaces: {key: 'webssh.hostRailCollapsed', collapsed: true},
        files: {key: 'webssh.filesRailCollapsed', collapsed: false},
    };
    Object.values(preferences).forEach(preference => {
        try {
            const saved = localStorage.getItem(preference.key);
            if (saved !== null) preference.collapsed = saved === 'true';
        } catch { /* Storage is optional. */ }
    });
    const inFiles = () => document.body.dataset.primaryWorkspace === 'files';
    const preference = () => (inFiles() ? preferences.files : preferences.workspaces);
    // Files with both sides in use: the list gives its width to them and opens only to choose.
    let filled = false;
    let choosing = false;
    const isCollapsed = () => (inFiles() && (filled || preferences.files.collapsed) ? !choosing : preference().collapsed);
    const render = () => {
        const collapsed = isCollapsed();
        document.body.classList.toggle('hosts-collapsed', collapsed);
        document.body.dataset.hostRailRequested = String(!collapsed);
        button.setAttribute('aria-expanded', String(!collapsed));
        window.dispatchEvent(new Event('host-access-change'));
        window.dispatchEvent(new Event('resize'));
    };
    const show = open => {
        if (inFiles() && filled) choosing = open;
        else {
            choosing = false;
            preference().collapsed = !open;
            try { localStorage.setItem(preference().key, String(!open)); } catch { /* Optional preference. */ }
        }
        render();
    };
    button.addEventListener('click', () => {
        const wasFavorites = document.body.dataset.hostAccessFilter === 'favorites';
        document.body.dataset.hostAccessFilter = '';
        show(wasFavorites || isCollapsed());
    });
    document.getElementById('workspaceFavoritesBtn')?.addEventListener('click', () => {
        document.body.dataset.hostAccessFilter = 'favorites';
        show(true);
    });
    // The list is only needed to pick a host: it closes again once one is
    // chosen, on Escape, or when work continues. Beside one side of files it stays.
    const close = () => {
        if (isCollapsed() || (inFiles() && !choosing)) return;
        if (inFiles()) {
            choosing = false;
            render();
        } else show(false);
    };
    const access = document.getElementById('shellHostAccess');
    access?.addEventListener('click', event => { if (event.target.closest('.shell-host, .shell-guest, .shell-new-place button')) close(); });
    [access, button.parentElement].forEach(area => area?.addEventListener('keydown', event => {
        if (event.key !== 'Escape' || isCollapsed() || (inFiles() && !choosing)) return;
        close();
        button.focus();
    }));
    document.addEventListener('pointerdown', event => {
        if (event.target instanceof Element && event.target.closest('#terminalsContainer')) close();
    }, true);
    // With the click, so nothing moves away from under the pointer before it.
    // Captured, because a file row keeps its click to itself.
    document.addEventListener('click', event => {
        if (choosing && event.target instanceof Element && event.target.closest('#sftpFileManager')
            && !event.target.closest('[data-source-target], .fm-empty-source-cta')) close();
    }, true);
    window.addEventListener('file-workspace-change', () => {
        const next = window.sftpFileManager?.bothSidesOccupied() === true;
        if (next === filled) return;
        filled = next;
        choosing = false;
        if (inFiles()) render();
    });
    let shownInFiles = inFiles();
    window.addEventListener('primary-workspace-change', () => {
        if (shownInFiles === inFiles()) return;
        shownInFiles = inFiles();
        choosing = false;
        render();
    });
    window.FilesHostRail = {
        /** Opens the list to choose a place for the active side. */
        open() {
            if (!inFiles()) return;
            document.body.dataset.hostAccessFilter = '';
            if (isCollapsed()) {
                choosing = true;
                render();
            } else window.dispatchEvent(new Event('host-access-change'));
            // The list takes focus once it is visible, a frame after it starts to open.
            requestAnimationFrame(() => requestAnimationFrame(() => {
                const filter = document.getElementById('shellHostFilter');
                filter?.focus();
                filter?.select();
            }));
        },
    };
    // A container that comes to the front gets the whole width, wherever it was opened.
    let shownGuest = null;
    window.addEventListener('session-workspace-change', () => {
        const session = SessionManager.getSession(SessionManager.getActiveSession());
        const guest = session?.guest ? session.id : null;
        if (guest && guest !== shownGuest && !inFiles()) close();
        shownGuest = guest;
    });
    document.getElementById('shellSearchBtn')?.addEventListener('click', () => window.openCommandPalette?.());
    document.getElementById('shellConnectBtn')?.addEventListener('click', () => window.openDefaultConnectionModal?.());
    document.getElementById('workspaceRecentBtn')?.addEventListener('click', () => {
        if (inFiles()) window.sftpFileManager?.openQuickConnect();
        else window.openDefaultConnectionModal?.();
    });
    document.querySelectorAll('.management-toolbar-menu').forEach(menu => {
        menu.addEventListener('click', event => {
            if (!event.target.closest('button')) return;
            const focusWasInside = menu.contains(document.activeElement);
            menu.open = false;
            if (focusWasInside && menu.contains(document.activeElement)) menu.querySelector('summary')?.focus();
        });
        menu.addEventListener('keydown', event => {
            if (event.key === 'Escape') { menu.open = false; menu.querySelector('summary')?.focus(); event.stopPropagation(); }
        });
    });
    render();
})();
