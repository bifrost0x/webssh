/* Explicit file mutations bound to the source and directory shown at open. */
(() => {
    'use strict';

    // Returns why a single file name cannot be used, or null when it can.
    // An empty name has no message: the field is simply required.
    function leafProblem(name) {
        if (typeof name !== 'string' || name.length === 0) return ['', ''];
        if (/^\s+$/u.test(name)) return ['fm.nameBlank', 'Enter a name that is not only spaces.'];
        if (['.', '..'].includes(name)) return ['fm.nameDots', '"." and ".." cannot be used as names.'];
        if (/[\/\\]/u.test(name)) return ['fm.nameSeparator', 'Enter a name without / or \\, not a path.'];
        if (/[\u0000-\u001f\u007f-\u009f]/u.test(name)
            || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(name)) {
            return ['fm.nameCharacters', 'The name contains characters that cannot be used.'];
        }
        if (new TextEncoder().encode(name).length > 255) return ['fm.nameTooLong', 'The name is longer than 255 bytes.'];
        return null;
    }

    const visible = text => window.VisibleText?.mark(text) ?? text;

    const MAX_SERVER_DETAIL = 200;

    function validLeaf(name) { return leafProblem(name) === null; }

    function validMode(value) { return typeof value === 'string' && /^[0-7]{3}$/u.test(value); }

    // Compare the complete server snapshot digest without rounding remote size/mtime.
    // The signed token remains opaque authority: only the backend validates its HMAC.
    function metadataFingerprint(token) {
        if (typeof token !== 'string') return null;
        const match = /^[0-9]{1,12}\.([a-f0-9]{64})\.[a-f0-9]{64}$/u.exec(token);
        return match && match[0] === token ? match[1] : null;
    }

    class FileMutationDialog {
        constructor(manager, pane, file = null, options = {}) {
            this.manager = manager;
            const state = manager.panes[pane];
            // Rename targets one existing item; without the option a file means permissions.
            this.renameTarget = options.rename === true && file && !Array.isArray(file) ? file : null;
            if (this.renameTarget) file = null;
            const files = Array.isArray(file) ? file : (file ? [file] : []);
            this.batch = files.length > 1;
            this.targets = files.map(item => ({ path: manager.joinPath(state.path, item.name), name: item.name, outcome: 'pending' }));
            file = files[0] || null;
            this.batchPhase = this.batch ? 'inspecting' : null;
            this.batchIndex = 0;
            this.target = Object.freeze({ pane, state, sourceId: manager.getPaneSourceId(state), parent: state.path,
                version: state.mutationViewVersion || 0,
                path: (file || this.renameTarget) ? manager.joinPath(state.path, (file || this.renameTarget).name) : null });
            this.permissions = Boolean(file);
            this.rename = Boolean(this.renameTarget);
            this.createDirectory = !this.permissions && !this.rename && options.createDirectory === true;
            this.trigger = document.activeElement;
            this.closed = false;
            this.pending = false;
            this.uncertain = false;
            this.dialog = document.createElement('dialog');
            this.dialog.className = 'fm-mutation-dialog';
            this.dialog.setAttribute('aria-labelledby', 'fmMutationTitle');
            this.dialog.innerHTML = trustedHTML(`<form novalidate>
                <h3 id="fmMutationTitle"></h3><p class="fm-mutation-target"></p>
                <p class="fm-mutation-scope" hidden></p>
                <label class="fm-mutation-name"><span></span><input name="filename" autocomplete="off" required aria-describedby="fmMutationNameError"></label>
                <p class="fm-mutation-name-error" id="fmMutationNameError" hidden></p>
                <label class="fm-mutation-edit"><input name="edit" type="checkbox"><span></span></label>
                <fieldset class="fm-permissions"><legend></legend><div class="fm-permission-grid"></div>
                    <label class="fm-mutation-mode"><span></span><input name="mode" inputmode="numeric" maxlength="3" pattern="[0-7]{3}" autocomplete="off"></label>
                </fieldset><p class="fm-mutation-hint"></p><p class="fm-mutation-status" role="status" aria-live="polite"></p>
                <ul class="fm-mutation-results" hidden></ul>
                <div class="fm-mutation-actions"><button type="button" class="btn btn-secondary" data-close></button><button type="submit" class="btn btn-primary"></button></div>
            </form>`);
            const text = (selector, key, fallback) => { this.dialog.querySelector(selector).textContent = manager.t(key, fallback); };
            text('h3', this.permissions ? 'fm.permissions' : this.createDirectory ? 'fm.newFolder' : 'fm.newFile', this.permissions ? 'Permissions' : this.createDirectory ? 'New Folder' : 'New file');
            this.dialog.querySelector('.fm-mutation-target').textContent = `${state.source?.label || this.target.sourceId}\n${visible(this.target.path || this.target.parent)}`;
            text('.fm-mutation-name span', this.createDirectory ? 'fm.folderName' : 'fm.fileName', this.createDirectory ? 'Folder name' : 'File name');
            text('.fm-mutation-edit span', 'fm.editAfterCreate', 'Open in editor after creation');
            text('legend', 'fm.unixPermissions', 'Unix permissions');
            text('.fm-mutation-mode span', 'fm.octalMode', 'Octal permissions');
            text('[data-close]', 'common.cancel', 'Cancel');
            text('[type="submit"]', this.permissions ? 'fm.applyPermissions' : this.createDirectory ? 'fm.createFolder' : 'fm.createFile', this.permissions ? 'Apply permissions' : this.createDirectory ? 'Create folder' : 'Create file');
            text('.fm-mutation-hint', this.permissions ? 'fm.permissionsHint' : this.createDirectory ? 'fm.newFolderHint' : 'fm.newFileHint', this.permissions
                ? 'Directory execute means traverse. Removing owner access can lock you out. Unix mode is not a full ACL view.'
                : this.createDirectory ? 'Creates one folder in this directory without replacing existing items. Enter a name, not a path.'
                    : 'Creates an empty file without replacing existing items. SFTP files start with private permissions.');
            if (this.rename) {
                text('h3', 'fm.rename', 'Rename');
                text('.fm-mutation-name span', 'fm.newName', 'New name');
                text('[type="submit"]', 'fm.rename', 'Rename');
                text('.fm-mutation-hint', 'fm.renameHint', 'Renames the item in this directory. Enter a name, not a path.');
            }
            this.name = this.dialog.querySelector('[name="filename"]');
            this.mode = this.dialog.querySelector('[name="mode"]');
            this.button = this.dialog.querySelector('[type="submit"]');
            this.status = this.dialog.querySelector('[role="status"]');
            this.grid = this.dialog.querySelector('.fm-permission-grid');
            this.results = this.dialog.querySelector('.fm-mutation-results');
            this.results.hidden = !this.batch;
            this.updatePermissionHint();
            if (this.batch) {
                this.dialog.querySelector('.fm-mutation-target').textContent = `${state.source?.label || this.target.sourceId}\n${this.targets.length} ${manager.t('fm.selectedItems', 'selected items')}`;
                text('.fm-mutation-hint', 'fm.batchPermissionsHint', 'Applies the same mode to each selected item, without recursion. Rechecks each item before applying. Stops on metadata changes or the first error; completed changes remain.');
                this.renderBatch();
            }
            this.onDisconnect = () => {
                if (this.batch && !['done', 'stopped'].includes(this.batchPhase)) this.stopBatch('fm.batchDisconnected', 'Connection lost. Remaining items were not sent.');
            };
            manager.socket.on?.('disconnect', this.onDisconnect);
            this.dialog.querySelector('.fm-permissions').hidden = !this.permissions;
            this.dialog.querySelector('.fm-mutation-name').hidden = this.permissions;
            this.dialog.querySelector('.fm-mutation-edit').hidden = this.permissions || this.createDirectory || this.rename;
            if (this.rename) this.name.value = this.renameTarget.name;
            this.buildPermissionGrid();
            this.dialog.addEventListener('keydown', event => event.stopPropagation());
            this.dialog.addEventListener('close', () => this.close());
            this.dialog.querySelector('[data-close]').addEventListener('click', () => this.close());
            this.dialog.querySelector('form').addEventListener('submit', event => { event.preventDefault(); this.submit(); });
            this.nameError = this.dialog.querySelector('.fm-mutation-name-error');
            this.name.addEventListener('input', () => {
                // A server error refers to the submitted name, not to the edited one.
                if (this.serverError) this.setServerError(null);
                this.update();
            });
            this.mode.addEventListener('input', () => { this.syncChecks(); this.update(); });
            document.body.prepend(this.dialog);
            this.dialog.showModal();
            (this.permissions ? this.dialog.querySelector('[data-close]') : this.name).focus();
            if (this.rename) {
                // Preselect the base name so typing keeps the extension.
                const dot = this.renameTarget.is_dir ? -1 : this.name.value.lastIndexOf('.');
                this.name.setSelectionRange(0, dot > 0 ? dot : this.name.value.length);
            }
            this.update();
            if (this.batch) this.advanceBatch();
            else if (this.permissions) this.send('get_file_permissions', { path: this.target.path });
        }

        updatePermissionHint() {
            const scope = this.dialog.querySelector('.fm-mutation-scope');
            scope.hidden = !this.permissions || (!this.batch && this.objectType !== 'directory');
            if (this.batch) {
                scope.textContent = this.manager.t('fm.batchPermissionsScope', 'Only selected items are changed. Contents of selected folders are not changed.');
            } else if (this.objectType === 'directory') {
                scope.textContent = this.manager.t('fm.folderPermissionsScope', 'Only this folder — contained files and subfolders are not changed.');
                this.dialog.querySelector('.fm-mutation-hint').textContent = this.manager.t('fm.folderPermissionsHint', 'For folders, x means traverse (enter). Removing x or write access can affect access through this folder, while the permission bits of its contents remain unchanged. Unix mode is not a full ACL view.');
            }
        }

        buildPermissionGrid() {
            const groups = [['owner', 'Owner'], ['group', 'Group'], ['others', 'Others']];
            for (const [groupIndex, [key, fallback]] of groups.entries()) {
                const row = document.createElement('div');
                const heading = document.createElement('span');
                heading.textContent = this.manager.t(`fm.permission.${key}`, fallback);
                row.appendChild(heading);
                for (const [bitIndex, permission] of ['read', 'write', 'execute'].entries()) {
                    const label = document.createElement('label');
                    const check = document.createElement('input');
                    check.type = 'checkbox';
                    check.dataset.bit = String(1 << (8 - groupIndex * 3 - bitIndex));
                    check.setAttribute('aria-label', `${heading.textContent}: ${this.manager.t(`fm.permission.${permission}`, permission)}`);
                    label.append(check, document.createTextNode(['r', 'w', 'x'][bitIndex]));
                    row.appendChild(label);
                    check.addEventListener('change', () => {
                        let mode = 0;
                        this.grid.querySelectorAll('input:checked').forEach(input => { mode |= Number(input.dataset.bit); });
                        this.mode.value = mode.toString(8).padStart(3, '0');
                        this.update();
                    });
                }
                this.grid.appendChild(row);
            }
        }

        isCurrent() {
            const state = this.manager.panes[this.target.pane];
            return this.manager.isOpen !== false && state === this.target.state
                && this.manager.getPaneSourceId(state) === this.target.sourceId && state.path === this.target.parent
                && (state.mutationViewVersion || 0) === this.target.version;
        }

        syncChecks() {
            const mode = validMode(this.mode.value) ? parseInt(this.mode.value, 8) : 0;
            this.grid.querySelectorAll('input').forEach(input => { input.checked = Boolean(mode & Number(input.dataset.bit)); });
        }

        update() {
            if (this.batch) {
                const ready = this.batchPhase === 'ready';
                this.button.disabled = !ready || this.pending || this.uncertain || !this.isCurrent()
                    || !validMode(this.mode.value) || this.targets.every(item => item.originalMode === this.mode.value);
                this.mode.disabled = !ready;
                this.grid.querySelectorAll('input').forEach(input => { input.disabled = !ready; });
                return;
            }
            this.button.disabled = this.pending || this.uncertain || !this.isCurrent()
                || (this.createDirectory && !this.manager.sourceCan(this.target.state, 'mkdir'))
                || (this.rename && (!this.manager.sourceCan(this.target.state, 'rename') || this.name.value === this.renameTarget.name))
                || (this.permissions ?!this.metadataToken || this.specialBits !== 0 || !validMode(this.mode.value) || this.mode.value === this.originalMode : !validLeaf(this.name.value));
            const locked = this.pending || this.uncertain || (this.permissions && (!this.metadataToken || this.specialBits !== 0));
            if (!this.permissions && this.nameError) {
                const problem = leafProblem(this.name.value);
                const reason = problem && problem[0] ? this.manager.t(problem[0], problem[1]) : '';
                this.nameError.textContent = reason;
                this.nameError.hidden = !reason;
                this.name.setAttribute('aria-invalid', String(Boolean(reason || this.serverError)));
            }
            this.name.disabled = locked;
            this.mode.disabled = locked;
            this.grid.querySelectorAll('input').forEach(input => { input.disabled = locked; });
        }

        send(operation, fields) {
            if (this.pending || this.closed || !this.isCurrent() || this.manager.socket.connected === false) return;
            const id = this.manager.registerOperationRequest(this.target.sourceId, operation);
            this.manager.pendingOperationRequests.get(id).mutationDialog = this;
            this.pendingId = id;
            this.pending = true;
            this.update();
            this.timer = setTimeout(() => {
                this.manager.pendingOperationRequests.delete(id);
                this.pending = false;
                this.uncertain = true;
                if (this.batch) {
                    const item = this.targets[this.batchIndex];
                    this.uncertain = operation === 'set_file_permissions';
                    if (this.uncertain) {
                        item.outcome = 'unknown';
                        this.stopBatch('fm.mutationUnknown', 'Result unknown. Close this dialog and refresh before taking further action.');
                    } else {
                        if (this.batchPhase !== 'stopped') item.outcome = 'failed';
                        item.error = this.manager.t('fm.batchInspectionTimeout', 'Permissions inspection timed out. Reopen this dialog.');
                        this.stopBatch('fm.batchStopped', 'Stopped. Remaining items were not sent.');
                    }
                    this.renderBatch();
                    this.refreshBatch();
                    return;
                }
                if (!this.closed) {
                    this.status.textContent = this.manager.t('fm.mutationUnknown', 'Result unknown. Close this dialog and refresh before taking further action.');
                    this.update();
                }
            }, 15000);
            this.manager.socket.emit(operation, { source_id: this.target.sourceId, request_id: id, ...fields });
        }

        // Permissions that remove the owner's own access need a confirmation;
        // the dialog may have closed or changed while it was open.
        async confirmLockout(mode) {
            if (!await window.WebSSHConfirm.ask({
                title: this.manager.t('fm.permissionLockout', 'This removes owner access. Apply these permissions?'),
                confirmLabel: this.manager.t('fm.applyPermissions', 'Apply permissions'),
            })) return false;
            this.update();
            return this.dialog?.open !== false && !this.button.disabled && this.mode.value === mode;
        }

        async submit() {
            this.update();
            if (this.button.disabled) return;
            if (this.batch) {
                const mode = parseInt(this.mode.value, 8);
                if (this.targets.some(item => {
                    const required = item.objectType === 'directory' ? 0o700 : 0o600;
                    return (mode & required) !== required;
                }) && !await this.confirmLockout(this.mode.value)) return;
                this.applyMode = this.mode.value;
                this.batchPhase = 'applying';
                this.batchIndex = 0;
                this.advanceBatch();
                return;
            }
            if (this.permissions) {
                const mode = parseInt(this.mode.value, 8);
                const required = this.objectType === 'directory' ? 0o700 : 0o600;
                if ((mode & required) !== required && !await this.confirmLockout(this.mode.value)) return;
                this.send('set_file_permissions', { path: this.target.path, mode: this.mode.value, expected_metadata: this.metadataToken });
            } else if (this.rename) {
                this.setServerError(null);
                this.createdName = this.name.value;
                this.send('rename_file', {
                    old_path: this.target.path,
                    new_path: this.manager.joinPath(this.target.parent, this.createdName),
                });
            } else {
                this.editAfterCreate = this.dialog.querySelector('[name="edit"]').checked;
                this.createdName = this.name.value;
                if (this.createDirectory) this.send('create_directory', { remote_path: this.manager.joinPath(this.target.parent, this.createdName) });
                else this.send('create_file', { parent_path: this.target.parent, name: this.createdName });
            }
        }

        receive(data, operation, failed) {
            if (data.request_id !== this.pendingId) return;
            clearTimeout(this.timer);
            this.pending = false;
            if (this.batch) {
                this.receiveBatch(data, operation, failed);
                // A late GET can finish the last pending request after an earlier
                // write succeeded and the user closed or disconnected the batch.
                this.refreshBatch();
                return;
            }
            if (failed) {
                this.uncertain = ['OUTCOME_UNKNOWN', 'MODE_MISMATCH', 'METADATA_CHANGED'].includes(data.code);
                if (!this.closed && operation === 'rename_file') {
                    this.setServerError(this.renameError(data));
                    this.update();
                    if (!this.name.disabled) this.name.focus();
                    return;
                }
                if (!this.closed) {
                    this.status.textContent = this.manager.fileRefusalText?.(data)
                        || (operation === 'create_directory' ? this.folderError(data) : data.error);
                    if (data.code === 'MODE_MISMATCH' && validMode(data.actual_mode)) {
                        this.mode.value = data.actual_mode;
                        this.syncChecks();
                        this.status.textContent += ` ${this.manager.t('fm.octalMode', 'Octal permissions')}: ${data.actual_mode}`;
                    }
                    this.update();
                }
                return;
            }
            if (operation === 'get_file_permissions') {
                if (this.closed || !this.isCurrent()) return;
                this.originalMode = data.mode;
                this.specialBits = data.special_bits;
                this.objectType = data.object_type;
                this.updatePermissionHint();
                this.metadataToken = data.metadata_token;
                this.mode.value = data.mode;
                this.syncChecks();
                this.status.textContent = this.specialBits ? this.manager.t('fm.specialPermissions', 'Special permission bits are present. Editing is unavailable.') : '';
                this.update();
                return;
            }
            const mayEdit = operation === 'create_file' && this.editAfterCreate && !this.closed && this.isCurrent();
            if (!this.closed) this.close();
            const [successKey, successFallback] = {
                create_file: ['fm.fileCreated', 'File created'],
                create_directory: ['fm.folderCreated', 'Folder created'],
                rename_file: ['fm.renamedSuccess', 'Renamed successfully'],
            }[operation] || ['fm.permissionsChanged', 'Permissions changed'];
            this.manager.showNotification(this.manager.t(successKey, successFallback), 'success');
            this.target.state.restoreFocusName = ['create_file', 'create_directory', 'rename_file'].includes(operation) ? this.createdName : null;
            if (operation === 'rename_file' && this.target.state) {
                this.target.state.restoreFocusName = String(data.new_path || '').split('/').pop() || null;
                this.target.state.focusIfLost = true;
            }
            this.manager.refreshSource(this.target.sourceId);
            if (mayEdit) window.FilePreview?.openForEditing?.(this.target.sourceId, data.path, this.createdName);
        }

        // Server messages are English; show the translated reason for each code.
        renameError(data) {
            const reasons = {
                CONFLICT: ['fm.renameConflict', 'An item with this name already exists.'],
                PERMISSION_DENIED: ['fm.renameDenied', 'Permission denied. You cannot rename items in this directory.'],
                NOT_FOUND: ['fm.renameNotFound', 'The item no longer exists. Refresh the directory.'],
                INVALID_REQUEST: ['fm.renameInvalid', 'This name cannot be used here.'],
                SOURCE_UNAVAILABLE: ['fm.renameUnavailable', 'The file source is unavailable. Reconnect and try again.'],
                OUTCOME_UNKNOWN: ['fm.mutationUnknown', 'Result unknown. Close this dialog and refresh before taking further action.'],
            };
            const refusal = this.manager.fileRefusalText?.(data);
            if (refusal) return refusal;
            if (Object.hasOwn(reasons, data?.code)) return this.manager.t(...reasons[data.code]);
            const generic = this.manager.t('fm.renameFailed', 'The item could not be renamed. Check the source connection and try again.');
            // Unknown codes keep the server's reason; it is shown as text only.
            const detail = typeof data?.error === 'string' ? data.error.replace(/\s+/g, ' ').trim() : '';
            if (!detail) return generic;
            return `${generic} ${detail.length > MAX_SERVER_DETAIL ? `${detail.slice(0, MAX_SERVER_DETAIL - 1)}…` : detail}`;
        }

        setServerError(message) {
            this.serverError = Boolean(message);
            this.status.textContent = message || '';
            this.status.classList?.toggle('is-error', this.serverError);
            if (this.serverError) {
                this.status.id = 'fmMutationStatus';
                this.name.setAttribute('aria-describedby', 'fmMutationNameError fmMutationStatus');
            } else {
                this.name.setAttribute('aria-describedby', 'fmMutationNameError');
            }
            this.name.setAttribute('aria-invalid', String(this.serverError));
        }

        folderError(data) {
            const reasons = {
                'Failed to create directory: Permission denied': ['fm.folderCreateDenied', 'Permission denied. Choose a directory where you can create folders.'],
                'Failed to create directory: File or directory already exists': ['fm.folderAlreadyExists', 'An item with this name already exists.'],
            };
            const [key, fallback] = Object.hasOwn(reasons, data.error) ? reasons[data.error]
                : ['fm.folderCreateFailed', 'The folder could not be created. Check the source connection and try again.'];
            return this.manager.t(key, fallback);
        }

        renderBatch() {
            if (!this.results || this.closed) return;
            this.results.replaceChildren(...this.targets.map(item => {
                const row = document.createElement('li');
                row.dataset.outcome = item.outcome;
                const labels = {
                    'in-flight': ['fm.batchPending', 'Pending'],
                    pending: ['fm.batchPending', 'Pending'], inspected: ['fm.batchInspected', 'Inspected'],
                    completed: ['fm.batchCompleted', 'Changed'], unchanged: ['fm.batchUnchanged', 'Already matches'],
                    failed: ['fm.batchFailed', 'Failed'], unknown: ['fm.batchUnknown', 'Result unknown'],
                    'not-sent': ['fm.batchNotSent', 'Not sent'],
                };
                const [key, fallback] = labels[item.outcome];
                row.textContent = `${visible(item.name)}: ${this.manager.t(key, fallback)}${item.error ? ` — ${item.error}` : ''}`;
                return row;
            }));
        }

        refreshBatch() {
            if (!this.pending && !this.batchRefreshed && this.batchStarted) {
                this.batchRefreshed = true;
                this.manager.refreshSource(this.target.sourceId);
            }
        }

        stopBatch(key, fallback) {
            if (this.batchPhase === 'stopped' || this.batchPhase === 'done') return;
            this.batchPhase = 'stopped';
            this.targets.forEach(item => {
                if (item.outcome === 'in-flight') item.outcome = 'unknown';
                else if (['pending', 'inspected'].includes(item.outcome)) item.outcome = 'not-sent';
            });
            if (!this.closed) this.status.textContent = this.manager.t(key, fallback);
            this.renderBatch();
            this.update();
            this.refreshBatch();
        }

        advanceBatch() {
            if (this.closed || !this.isCurrent() || this.manager.socket?.connected === false) {
                this.stopBatch('fm.batchStopped', 'Stopped. Remaining items were not sent.');
                return;
            }
            if (!['inspecting', 'applying'].includes(this.batchPhase)) return;
            if (this.batchIndex === this.targets.length) {
                if (this.batchPhase === 'inspecting') {
                    this.batchPhase = 'ready';
                    const first = this.targets[0].originalMode;
                    this.mode.value = this.targets.every(item => item.originalMode === first) ? first : '';
                    this.syncChecks();
                    this.status.textContent = this.mode.value ? '' : this.manager.t('fm.batchMixedModes', 'Permissions differ. Enter a mode to apply to all selected items.');
                } else {
                    this.batchPhase = 'done';
                    this.status.textContent = this.manager.t('fm.batchFinished', 'Finished. Review the result for each item.');
                    this.refreshBatch();
                }
                this.renderBatch();
                this.update();
                return;
            }
            const item = this.targets[this.batchIndex];
            // Freshly inspect every target, including ones whose mode already matched.
            this.send('get_file_permissions', { path: item.path });
            this.renderBatch();
            this.update();
        }

        receiveBatch(data, operation, failed) {
            const item = this.targets[this.batchIndex];
            if (!item) return;
            if (failed) {
                item.outcome = ['OUTCOME_UNKNOWN', 'MODE_MISMATCH'].includes(data.code) ? 'unknown' : 'failed';
                item.error = data.error;
                if (data.code === 'MODE_MISMATCH' && validMode(data.actual_mode)) item.error += ` (${data.actual_mode})`;
                this.stopBatch('fm.batchStopped', 'Stopped. Remaining items were not sent.');
                this.renderBatch();
                this.refreshBatch();
                return;
            }
            if (operation === 'get_file_permissions') {
                if (this.closed || !this.isCurrent() || this.manager.socket?.connected === false) {
                    this.stopBatch('fm.batchStopped', 'Stopped. Remaining items were not sent.');
                    return;
                }
                if (!['inspecting', 'applying'].includes(this.batchPhase)) return;
                const fingerprint = metadataFingerprint(data.metadata_token);
                if (!fingerprint || (this.batchPhase === 'applying' && fingerprint !== item.metadataFingerprint)) {
                    item.outcome = 'failed';
                    item.error = this.manager.t('fm.batchMetadataChanged', 'The file metadata changed. Reopen the permissions dialog.');
                    this.stopBatch('fm.batchMetadataChanged', 'The file metadata changed. Reopen the permissions dialog.');
                    return;
                }
                if (!validMode(data.mode) || data.special_bits !== 0 || !['file', 'directory'].includes(data.object_type)) {
                    item.outcome = 'failed';
                    item.error = this.manager.t('fm.specialPermissions', 'Special permission bits are present. Editing is unavailable.');
                    this.stopBatch('fm.batchStopped', 'Stopped. Remaining items were not sent.');
                    return;
                }
                if (this.batchPhase === 'inspecting') {
                    Object.assign(item, { originalMode: data.mode, objectType: data.object_type,
                        metadataToken: data.metadata_token, metadataFingerprint: fingerprint, outcome: 'inspected' });
                } else if (data.mode === this.applyMode) {
                    item.outcome = 'unchanged';
                } else {
                    this.batchStarted = true;
                    item.outcome = 'in-flight';
                    this.send('set_file_permissions', { path: item.path, mode: this.applyMode, expected_metadata: data.metadata_token });
                    this.renderBatch();
                    this.update();
                    return;
                }
            } else {
                item.outcome = 'completed';
            }
            this.renderBatch();
            if (this.batchPhase === 'stopped') { this.refreshBatch(); return; }
            this.batchIndex++;
            this.advanceBatch();
        }

        close() {
            if (this.closed) return;
            if (this.batch) this.stopBatch('fm.batchStopped', 'Stopped. Remaining items were not sent.');
            this.closed = true;
            this.manager.socket.off?.('disconnect', this.onDisconnect);
            this.dialog.close();
            this.dialog.remove();
            if (this.trigger?.isConnected) this.trigger.focus();
            if (this.manager.mutationDialog === this) this.manager.mutationDialog = null;
        }

        static handle(manager, data, operation, failed = false) {
            const pending = manager.pendingOperationRequests?.get(data?.request_id);
            if (!pending?.mutationDialog || pending.sourceId !== data.source_id || pending.operation !== operation) return false;
            manager.consumeOperationResponse(data, operation);
            pending.mutationDialog.receive(data, operation, failed);
            return true;
        }
    }

    window.FileMutationDialog = FileMutationDialog;
    if (typeof module !== 'undefined') module.exports = { leafProblem, validLeaf, validMode, FileMutationDialog };
})();
