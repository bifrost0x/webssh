/* Texts about file entries: what a delete or an overwrite concerns, and the
   order of a listing. Names are shown with VisibleText, never changed. */
(function (root) {
    'use strict';

    const LISTED_NAMES = 10;
    const mark = text => root.VisibleText?.mark(text) ?? String(text ?? '');

    // "nas (root@10.0.0.5:22)", or "root@10.0.0.5:22" without an own name.
    function sourceText(source) {
        const label = source?.label || '';
        const endpoint = source?.endpoint || '';
        if (!label || !endpoint || label === endpoint) return mark(label || endpoint);
        const host = label.slice(label.lastIndexOf('@') + 1);
        if (label.includes('@') && endpoint.startsWith(`${host}:`)) return mark(label + endpoint.slice(host.length));
        return mark(`${label} (${endpoint})`);
    }

    function deleteQuestion(manager, state, items) {
        const t = (key, fallback) => manager.t(key, fallback);
        const folders = items.filter(item => item.is_dir).length;
        const single = items.length === 1;
        const lines = [sourceText(state.source)];
        if (single) {
            lines.push(mark(manager.joinPath(state.path, items[0].name)));
            if (folders) lines.push(t('fm.deleteFolderContent', 'Folder and everything in it'));
        } else {
            lines.push(mark(state.path), '', ...items.slice(0, LISTED_NAMES).map(item => mark(item.name) + (item.is_dir ? '/' : '')));
            if (items.length > LISTED_NAMES) {
                lines.push(t('fm.deleteMoreNames', 'and {count} more').replace('{count}', String(items.length - LISTED_NAMES)));
            }
            lines.push('');
            if (folders) lines.push(t('fm.deleteFoldersContent', 'Folders, with everything in them: {count}').replace('{count}', String(folders)));
            if (items.length === state.files.length && manager.isDirectoryContinuationCursor(state.nextDirectoryCursor)) {
                lines.push(t('fm.selectedLoadedOnly', 'Only loaded entries are selected. This folder contains more.'));
            }
        }
        lines.push(t('fm.cannotBeUndone', 'This cannot be undone!'));
        return {
            title: single
                ? t('fm.deleteConfirmOne', 'Delete "{name}"?').replace('{name}', () => mark(items[0].name))
                : t('fm.deleteConfirmMany', 'Delete {count} items?').replace('{count}', String(items.length)),
            message: lines.filter((line, index) => line || index > 0).join('\n'),
        };
    }

    const sizeAndDate = (manager, file) => [
        Number.isFinite(file?.size) && !file.is_dir ? manager.formatSize(file.size) : '',
        file?.modified ? manager.formatModified(file.modified) : '',
    ].filter(Boolean).join(', ');

    // The entry at path, if an open pane lists its folder.
    function listedEntry(states, sourceId, path) {
        const at = path.lastIndexOf('/');
        const parent = path.slice(0, at) || '/';
        const fold = value => (sourceId.startsWith('smb') ? value.toLowerCase() : value);
        const name = fold(path.slice(at + 1));
        return states.filter(state => state.path === parent && !state.loading && !state.error)
            .flatMap(state => state.files).find(file => fold(file.name) === name);
    }

    // The lines under an overwrite question: where, and both files as far
    // as the page knows them.
    function conflictLines(manager, { remotePath, sourceId, size, modified } = {}) {
        if (!remotePath || !sourceId) return [];
        const states = manager.getPaneStateEntries().map(({ state }) => state)
            .filter(state => manager.getPaneSourceId(state) === sourceId);
        const lines = [sourceText(states[0]?.source), mark(remotePath)];
        const entry = listedEntry(states, sourceId, remotePath);
        const existing = sizeAndDate(manager, entry);
        const incoming = sizeAndDate(manager, { size, modified });
        if (existing) lines.push(manager.t('fm.conflictExisting', 'Existing: {details}').replace('{details}', () => existing));
        if (incoming) lines.push(manager.t('fm.conflictIncoming', 'New: {details}').replace('{details}', () => incoming));
        return lines.filter(Boolean);
    }

    // Folders first; equal values and folders fall back to the name.
    function compare({ key = 'name', descending = false } = {}) {
        const direction = descending ? -1 : 1;
        return (a, b) => {
            if (Boolean(a.is_dir) !== Boolean(b.is_dir)) return a.is_dir ? -1 : 1;
            const byName = a.name.localeCompare(b.name);
            if (key === 'name') return direction * byName;
            if (key === 'size' && a.is_dir) return byName;
            return direction * ((Number(a[key]) || 0) - (Number(b[key]) || 0)) || byName;
        };
    }

    root.FileEntryText = Object.freeze({ sourceText, deleteQuestion, conflictLines, compare });
})(window);
