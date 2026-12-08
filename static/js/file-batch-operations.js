/* Deletes of several items and the folders of a dropped folder, sent one
   request at a time. The server runs a limited number of requests per
   connection and refuses the rest, so a burst would lose part of the batch.
   Source and paths are fixed at the start: a pane that moves on cannot
   redirect the rest. Every run ends with one summary that counts what the
   server confirmed. */
(function (root) {
    'use strict';

    // Refused before it ran, so the same request may be sent again.
    const RETRY_LIMIT_MS = 90000;
    const PROGRESS_DELAY_MS = 600;
    // No later request can succeed after these.
    const CONNECTION_LOST = new Set([
        'unavailable', 'timeout', 'SOURCE_UNAVAILABLE', 'SHARE_UNAVAILABLE',
    ]);
    // The server or the connection gave no answer that settles the item.
    const UNCONFIRMED = new Set([...CONNECTION_LOST, 'TIMEOUT', 'OUTCOME_UNKNOWN', 'CANCELLED', 'cancelled']);

    const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

    function send(manager, event, payload) {
        const requestId = manager.registerOperationRequest(payload.source_id, event);
        const pending = manager.pendingOperationRequests?.get(requestId);
        // The summary reports the item; the events of it stay silent.
        if (pending) pending.quiet = true;
        return new Promise(resolve => {
            const finish = reply => {
                manager.pendingOperationRequests?.delete(requestId);
                resolve(reply || { success: false, code: 'unavailable' });
            };
            try {
                manager.socket.emit(event, { ...payload, request_id: requestId }, finish);
            } catch {
                finish(null);
            }
        });
    }

    async function request(manager, event, payload, progress) {
        let waited = 0;
        for (;;) {
            const reply = await send(manager, event, payload);
            if (reply.success || reply.code !== 'rate_limited'
                || waited >= RETRY_LIMIT_MS || progress.stopped) return reply;
            const delay = Math.min(15000, Math.max(250, Number(reply.retry_after_ms) || 0));
            waited += delay;
            await wait(delay);
            if (progress.stopped) return reply;
        }
    }

    // A notice with the count and a Stop button, shown once a run takes a
    // moment. Stop lets the running request finish and sends no more.
    function startProgress(manager, total, text) {
        const progress = { stopped: false, done: 0 };
        let notice = null;
        let copy = null;
        const label = () => text.replace('{done}', String(progress.done)).replace('{count}', String(total));
        const timer = setTimeout(() => {
            const container = root.document?.getElementById?.('notificationContainer');
            if (!container || typeof root.document.createElement !== 'function') return;
            notice = root.document.createElement('div');
            notice.className = 'notification notification-info notification-dismissible';
            notice.setAttribute('role', 'group');
            copy = root.document.createElement('span');
            copy.className = 'notification-copy';
            copy.textContent = label();
            notice.setAttribute('aria-label', copy.textContent);
            notice.append(copy);
            if (total > 1) {
                const stop = root.document.createElement('button');
                stop.type = 'button';
                stop.className = 'notification-action';
                stop.textContent = manager.t('fm.batchStop', 'Stop');
                stop.addEventListener('click', () => {
                    progress.stopped = true;
                    stop.disabled = true;
                    stop.textContent = manager.t('fm.batchStopping', 'Stopping...');
                });
                notice.append(stop);
            }
            container.append(notice);
        }, PROGRESS_DELAY_MS);
        timer?.unref?.();
        progress.advance = () => {
            progress.done++;
            if (copy) copy.textContent = label();
        };
        progress.close = () => {
            clearTimeout(timer);
            notice?.remove();
        };
        return progress;
    }

    // Holds the source and the operation lock while run() works.
    async function locked(manager, sourceId, run) {
        manager.retainTransferSources([sourceId]);
        manager.transferExecutionInProgress = true;
        try {
            manager.updateWorkspaceActions();
            return await run();
        } finally {
            manager.transferExecutionInProgress = false;
            try {
                manager.updateWorkspaceActions();
            } finally {
                manager.releaseTransferSources([sourceId]);
                manager.flushPendingQuickDisconnects();
                void manager.processTransferQueue();
            }
        }
    }

    // Without a connection the listing would only time out: it waits for
    // the next one.
    function refresh(manager, sourceId) {
        if (manager.socket.connected === false && typeof manager.socket.once === 'function') {
            manager.socket.once('connect', () => manager.refreshSource(sourceId));
        } else {
            manager.refreshSource(sourceId);
        }
    }

    const reason = (manager, reply) => (['unavailable', 'timeout'].includes(reply.code)
        ? manager.t('fm.batchNoAnswer', 'WebSSH did not answer. Check the connection.')
        : manager.fileRefusalText(reply) || reply.error || '');

    function reportDelete(manager, paths, result) {
        const { deleted, failed, unconfirmed, firstError } = result;
        if (deleted === paths.length) {
            manager.showNotification(deleted === 1
                ? `${manager.t('fm.deleted', 'Deleted')}: ${paths[0]}`
                : manager.t('fm.deletedCount', 'Deleted: {count}').replace('{count}', String(deleted)), 'success');
            return;
        }
        if (paths.length === 1 && failed === 1) {
            manager.showNotification(firstError || manager.t('fm.deleteIncomplete', 'Not everything was deleted.'), 'error');
            return;
        }
        const parts = [
            ['fm.deletedCount', 'Deleted: {count}', deleted, true],
            ['fm.deleteFailedCount', 'Failed: {count}', failed],
            ['fm.deleteUnconfirmedCount', 'Not confirmed: {count}', unconfirmed],
            ['fm.deleteRemainingCount', 'Not processed: {count}', paths.length - deleted - failed - unconfirmed],
        ].filter(([, , count, always]) => always || count > 0)
            .map(([key, fallback, count]) => manager.t(key, fallback).replace('{count}', String(count)));
        const text = paths.length === 1 && unconfirmed === 1
            ? [manager.t('fm.deleteUnconfirmed', 'The deletion was not confirmed.')]
            : [manager.t('fm.deleteIncomplete', 'Not everything was deleted.'), `${parts.join(' · ')}.`];
        if (firstError) text.push(firstError);
        if (unconfirmed > 0) {
            text.push(manager.t('fm.deleteCheckFolder', 'Refresh the folder to see what is left.'));
        }
        manager.showNotification(text.join(' '), failed + unconfirmed > 0 ? 'error' : 'warning');
    }

    async function deletePaths(manager, sourceId, paths) {
        const result = { deleted: 0, failed: 0, unconfirmed: 0, firstError: '' };
        const progress = startProgress(manager, paths.length,
            manager.t('fm.deleteProgress', 'Deleting: {done} of {count}'));
        try {
            await locked(manager, sourceId, async () => {
                for (const path of paths) {
                    if (progress.stopped) break;
                    const reply = await request(manager, 'delete_item', { source_id: sourceId, path }, progress);
                    if (reply.success) {
                        result.deleted++;
                        progress.advance();
                        continue;
                    }
                    if (reply.code === 'rate_limited') {
                        // Never ran: it belongs to the items left alone.
                        result.firstError ||= progress.stopped ? '' : reason(manager, reply);
                        break;
                    }
                    if (UNCONFIRMED.has(reply.code)) result.unconfirmed++;
                    else result.failed++;
                    result.firstError ||= reason(manager, reply);
                    progress.advance();
                    if (CONNECTION_LOST.has(reply.code)) break;
                }
            });
        } finally {
            progress.close();
            refresh(manager, sourceId);
        }
        reportDelete(manager, paths, result);
        return result;
    }

    // A refused create is fine when the folder is already there: the drop
    // then adds to it. A folder that exists but cannot be listed counts too.
    async function folderExists(manager, sourceId, path, refusal, progress) {
        const reply = await request(manager, 'list_directory', { source_id: sourceId, remote_path: path, cursor: 0 }, progress);
        if (reply.success) return { exists: true };
        if (CONNECTION_LOST.has(reply.code)) return { exists: false, lost: reply };
        return { exists: refusal.code === 'CONFLICT' && reply.code === 'PERMISSION_DENIED' };
    }

    // Creates the folders, parents first. Returns the paths that could not
    // be created (with everything below them) and, when the run ended
    // early, why.
    async function createFolders(manager, sourceId, paths) {
        const result = { created: 0, missing: [], firstError: '', ended: null };
        const progress = startProgress(manager, paths.length,
            manager.t('fm.folderProgress', 'Creating folders: {done} of {count}'));
        try {
            for (const path of paths) {
                if (progress.stopped) {
                    result.ended = 'stopped';
                    break;
                }
                if (below(path, result.missing)) {
                    result.missing.push(path);
                    progress.advance();
                    continue;
                }
                const reply = await request(manager, 'create_directory', { source_id: sourceId, remote_path: path }, progress);
                if (reply.success) {
                    result.created++;
                    progress.advance();
                    continue;
                }
                let lost = CONNECTION_LOST.has(reply.code) || reply.code === 'rate_limited' ? reply : null;
                if (!lost) {
                    const probe = await folderExists(manager, sourceId, path, reply, progress);
                    lost = probe.lost || null;
                    if (!lost && !probe.exists) {
                        result.missing.push(path);
                        result.firstError ||= reason(manager, reply);
                    }
                }
                if (lost) {
                    result.ended = progress.stopped ? 'stopped' : 'lost';
                    result.firstError = progress.stopped ? '' : reason(manager, lost);
                    break;
                }
                progress.advance();
            }
        } finally {
            progress.close();
        }
        return result;
    }

    const below = (path, folders) => folders.some(folder => path === folder || path.startsWith(`${folder}/`));

    function reportFolders(manager, folders, result, fileCount) {
        if (result.ended) {
            const text = manager.t('fm.folderUploadEnded', 'No files were uploaded. Folders created: {created} of {count}.')
                .replace('{created}', String(result.created)).replace('{count}', String(folders.length));
            manager.showNotification([text, result.firstError].filter(Boolean).join(' '),
                result.ended === 'stopped' ? 'warning' : 'error');
            return;
        }
        if (result.missing.length > 0) {
            const text = manager.t('fm.foldersNotCreated', 'Folders that could not be created: {count}. Their files are not uploaded.')
                .replace('{count}', String(result.missing.length));
            manager.showNotification([text, result.firstError].filter(Boolean).join(' '), 'error');
            return;
        }
        if (fileCount > 0) return;
        if (result.created === 0) {
            manager.showNotification(manager.t('fm.foldersPresent', 'The folders already exist. Nothing to upload.'), 'info');
            return;
        }
        manager.showNotification(result.created === 1 && folders.length === 1
            ? `${manager.t('fm.folderCreated', 'Folder created')}: ${folders[0]}`
            : manager.t('fm.foldersCreated', 'Folders created: {count}').replace('{count}', String(result.created)), 'success');
    }

    async function collect(manager, entries, basePath) {
        const files = [];
        const folders = [];
        const visit = async (entry, parentPath) => {
            if (entry.isFile) {
                const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
                files.push({ file, parentPath });
            } else if (entry.isDirectory) {
                const path = manager.joinPath(parentPath, entry.name);
                folders.push(path);
                for (const child of await manager.readAllDirectoryEntries(entry)) await visit(child, path);
            }
        };
        for (const entry of entries) await visit(entry, basePath);
        return { files, folders };
    }

    // Uploads dropped files and folders: first the folders, then the files.
    async function uploadEntries(manager, entries, targetPane) {
        const sourceId = manager.getPaneSourceId(targetPane);
        const basePath = targetPane.path;
        await locked(manager, sourceId, async () => {
            let dropped;
            try {
                dropped = await collect(manager, entries, basePath);
            } catch {
                manager.showNotification(manager.t(
                    'fm.localUploadReadFailed',
                    'Could not read the selected local files or folders. Nothing was uploaded. Check access and select them again.',
                ), 'error');
                return;
            }
            const { files, folders } = dropped;
            const result = folders.length > 0
                ? await createFolders(manager, sourceId, folders)
                : { created: 0, missing: [], firstError: '', ended: null };
            if (folders.length > 0) reportFolders(manager, folders, result, files.length);
            if (result.ended || files.length === 0) {
                if (folders.length > 0) refresh(manager, sourceId);
                return;
            }
            const batch = manager.startUploadBatch(files.length, sourceId, targetPane);
            for (const { file, parentPath } of files) {
                if (below(parentPath, result.missing)) {
                    manager.recordUploadTerminal({
                        type: 'upload', batchId: batch.id, sourceId, error: result.firstError,
                    }, 'error');
                } else {
                    manager.uploadSingleFileToSSH(file, parentPath, sourceId, batch.id);
                }
            }
        });
    }

    root.FileBatchOperations = Object.freeze({ deletePaths, uploadEntries });
})(window);
