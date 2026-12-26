
class DragDropManager {
  constructor({sessionManager} = {}) {
    this.sessionManager = sessionManager;
    this.overlay = null;
    this.isDragging = false;
    this.dragCounter = 0;
    this.transferClient = null;
    this.pendingDrop = null;
    this.directoryRequestSequence = 0;

    this.handleDragEnter = this.handleDragEnter.bind(this);
    this.handleDragOver = this.handleDragOver.bind(this);
    this.handleDragLeave = this.handleDragLeave.bind(this);
    this.handleDrop = this.handleDrop.bind(this);
  }

  init() {
    this.createOverlay();
    this.attachGlobalListeners();
    this.setupUploadDialog();

    if (window.socket && window.BinaryTransferClient) {
      this.transferClient = window.BinaryTransferClient.forSocket(window.socket);
    }
  }

  createOverlay() {
    this.overlay = document.createElement('div');
    this.overlay.className = 'drag-drop-overlay';
    this.overlay.innerHTML = trustedHTML(`
      <div class="drag-drop-overlay__content">
        <div class="drag-drop-overlay__icon">
          <span class="material-icons">cloud_upload</span>
        </div>
        <div class="drag-drop-overlay__text">Drop files to upload</div>
        <div class="drag-drop-overlay__hint" id="dragDropHint">
          Files will be uploaded to the current directory
        </div>
      </div>
    `);

    this.overlay.style.cssText = `
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.8);
      backdrop-filter: blur(8px);
      display: none;
      align-items: center;
      justify-content: center;
      z-index: 999999;
      pointer-events: none;
    `;

    const style = document.createElement('style');
    style.textContent = `
      .drag-drop-overlay__content {
        text-align: center;
        color: white;
        pointer-events: none;
      }

      .drag-drop-overlay__icon {
        font-size: 120px;
        margin-bottom: 24px;
        animation: bounce 0.6s ease-in-out infinite alternate;
      }

      .drag-drop-overlay__icon .material-icons {
        font-size: inherit;
        color: var(--accent-primary, #58a6ff);
      }

      .drag-drop-overlay__text {
        font-size: 32px;
        font-weight: 500;
        margin-bottom: 12px;
        text-shadow: 0 2px 8px rgba(0, 0, 0, 0.5);
      }

      .drag-drop-overlay__hint {
        font-size: 16px;
        opacity: 0.8;
        text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
      }

      @keyframes bounce {
        from { transform: translateY(0); }
        to { transform: translateY(-20px); }
      }

      .drag-drop-zone-highlight {
        outline: 3px dashed var(--accent-primary, #58a6ff) !important;
        outline-offset: -3px;
        background: rgba(138, 180, 248, 0.1) !important;
      }
    `;

    document.head.appendChild(style);
    document.body.appendChild(this.overlay);
  }

  attachGlobalListeners() {
    document.addEventListener('dragenter', this.handleDragEnter);
    document.addEventListener('dragleave', this.handleDragLeave);
    document.addEventListener('dragover', this.handleDragOver);
    document.addEventListener('drop', this.handleDrop);

    document.addEventListener('dragend', () => {
      this.reset();
    });

    document.addEventListener('mouseup', () => {
      setTimeout(() => {
        if (this.dragCounter > 0) {
          this.reset();
        }
      }, 100);
    });
  }

  handleDragEnter(e) {
    if (!this.isFileDrag(e)) return;

    this.dragCounter++;

    if (this.dragCounter === 1) {
      this.showOverlay();
      this.updateOverlayMessage(e.dataTransfer?.items?.length ?? 0);
    }
  }

  handleDragOver(e) {
    if (!this.isFileDrag(e)) return;

    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
  }

  handleDragLeave(e) {
    if (!this.isFileDrag(e)) return;

    this.dragCounter--;

    if (this.dragCounter === 0) {
      this.hideOverlay();
    }
  }

  t(key, fallback) {
    return window.i18n?.t(key, fallback) ?? fallback;
  }

  setupUploadDialog() {
    const modal = document.getElementById('dropUploadModal');
    const close = () => {
      this.pendingDrop = null;
      window.ModalManager.close(modal);
    };
    document.getElementById('cancelDropUploadBtn')?.addEventListener('click', close);
    document.getElementById('closeDropUploadModal')?.addEventListener('click', close);
    document.getElementById('dropUploadForm')?.addEventListener('submit', async event => {
      event.preventDefault();
      const pending = this.pendingDrop;
      const path = document.getElementById('dropUploadPath').value.trim();
      if (!pending || !path) return;
      close();
      try {
        this.assertConnected(pending.session);
        await this.processEntries(pending.entries, pending.session, path);
      } catch (error) {
        window.showNotification?.(error.message, 'error');
      }
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && modal?.classList.contains('show')) this.pendingDrop = null;
    });
    modal?.addEventListener('click', event => {
      if (event.target === modal) this.pendingDrop = null;
    });
  }

  handleDrop(e) {
    if (!this.isFileDrag(e)) return;
    e.preventDefault();
    e.stopPropagation();
    this.hideOverlay();
    const session = this.getActiveSession();
    if (!session) return this.showQuickConnectDialog();
    if (session.guest) {
      window.showNotification?.(this.t('workspace.containerNoUpload', 'Files cannot be dropped into a container. Open the host to upload to it.'), 'info');
      return;
    }

    // Read DataTransfer while the drop event is active; browsers protect it later.
    const items = Array.from(e.dataTransfer?.items || []).filter(item => item.kind === 'file');
    const entries = items.length ? items.map(item => {
      const entry = item.webkitGetAsEntry?.();
      // Capture ordinary files while DataTransfer is readable. Directory entries
      // still need their reader; a later entry.file callback is unnecessary for
      // files and can fail once the browser has closed the drop's data store.
      const file = entry?.isDirectory ? null : item.getAsFile?.();
      return file ? {file} : entry ? {entry} : {};
    }).filter(item => item.entry || item.file)
      : Array.from(e.dataTransfer?.files || [], file => ({file}));
    if (!entries.length) return;
    this.pendingDrop = {session: {...session}, entries};
    document.getElementById('dropUploadFileName').value = entries
      .map(item => (item.entry || item.file).name).join(', ');
    document.getElementById('dropUploadPath').value = '.';
    document.getElementById('dropUploadTarget').textContent =
      `${session.username}@${session.host}:${session.port || 22}`;
    window.ModalManager.open(document.getElementById('dropUploadModal'));
  }

  assertConnected(session) {
    if (!window.socket?.connected || !(this.sessionManager || window.SessionManager)?.getSession(session.id)?.connected) {
      throw new Error(this.t('fm.noActiveSession', 'No active SSH session'));
    }
  }

  joinPath(base, name) {
    return `${base.replace(/\/+$/, '')}/${name}`;
  }

  async processEntries(entries, session, basePath) {
    for (const {entry, file} of entries) {
      if (entry?.isDirectory) {
        await this.uploadDirectory(entry, session, basePath);
      } else {
        const upload = file || await new Promise((resolve, reject) => entry.file(resolve, reject));
        this.uploadFileToPath(upload, this.joinPath(basePath, upload.name), session);
      }
    }
  }

  // Sends one file request and waits for its answer: the success event or
  // an error with the same request id.
  fileRequest(event, payload, successEvent, session, timeoutMessage,
    requestId = `terminal-drop:${event}:${Date.now()}:${++this.directoryRequestSequence}`) {
    this.assertConnected(session);
    const socket = window.socket;
    return new Promise((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(timer);
        socket.off(successEvent, succeeded);
        socket.off('error', failed);
        socket.off('disconnect', disconnected);
      };
      const matches = data => data?.request_id === requestId && data?.source_id === payload.source_id;
      const succeeded = data => { if (matches(data)) { cleanup(); resolve(data); } };
      const failed = data => {
        if (!matches(data)) return;
        cleanup();
        reject(Object.assign(new Error(data.error), {code: data.code}));
      };
      const disconnected = () => { cleanup(); reject(new Error(this.t('fm.noActiveSession', 'No active SSH session'))); };
      const timer = setTimeout(() => { cleanup(); reject(new Error(timeoutMessage)); }, 15000);
      socket.on(successEvent, succeeded);
      socket.on('error', failed);
      socket.on('disconnect', disconnected);
      socket.emit(event, {...payload, request_id: requestId});
    });
  }

  // A folder that already exists is fine: the drop adds to it, as an
  // upload through the file manager does.
  async createDirectory(path, session) {
    const sourceId = session.fileSource?.sourceId || `sftp-session:${session.id}`;
    const timeout = this.t('dropUpload.timeout', 'Creating the destination folder timed out.');
    try {
      await this.fileRequest('create_directory', {source_id: sourceId, remote_path: path}, 'directory_created', session, timeout);
    } catch (error) {
      if (error.code !== 'CONFLICT') throw error;
      const listingId = `terminal-drop:list_directory:${Date.now()}:${++this.directoryRequestSequence}`;
      try {
        await this.fileRequest('list_directory', {source_id: sourceId, remote_path: path, cursor: 0}, 'directory_listing', session, timeout, listingId);
      } catch {
        throw error;
      } finally {
        // Only the first page is read: a larger folder would otherwise keep
        // one of the few open listings of this user until it expires.
        try {
          window.socket.emit('cancel_directory_listing', {
            source_id: sourceId, request_id: `${listingId}:cancel`, listing_request_id: listingId,
          });
        } catch { /* the listing expires on its own */ }
      }
    }
  }

  async uploadDirectory(directoryEntry, session, basePath) {
    const dirPath = this.joinPath(basePath, directoryEntry.name);
    await this.createDirectory(dirPath, session);
    const reader = directoryEntry.createReader();
    while (true) {
      const entries = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (!entries.length) break;
      await this.processEntries(entries.map(entry => ({entry})), session, dirPath);
    }
  }

  uploadFileToPath(file, remotePath, session) {
    this.assertConnected(session);
    const sourceId = session.fileSource?.sourceId || `sftp-session:${session.id}`;
    FileTransferManager.uploadFile(sourceId, file, remotePath);
  }

  getActiveSession() {
    const manager = this.sessionManager || window.SessionManager;
    const id = typeof manager?.getWorkspaceSession === 'function'
      ? manager.getWorkspaceSession() : manager?.getActiveSession();
    const session = id ? manager.getSession(id) : null;
    return session?.connected ? session : null;
  }

  showQuickConnectDialog() {
    if (window.showNotification) {
      window.showNotification((window.i18n ? window.i18n.t('toast.connectBeforeUpload') : 'Please connect to a server first, then try uploading again.'), 'warning');
    }

    const connectionModal = document.getElementById('connectionModal');
    if (connectionModal && window.ModalManager) {
      window.ModalManager.open(connectionModal);
    }
  }

  showOverlay() {
    if (this.overlay) {
      this.overlay.style.display = 'flex';
    }
  }

  hideOverlay() {
    if (this.overlay) {
      this.overlay.style.display = 'none';
    }
    this.dragCounter = 0;
  }

  reset() {
    this.dragCounter = 0;
    this.hideOverlay();
  }

  // count is the number of dragged items as the browser reports them; a
  // folder is one item.
  updateOverlayMessage(count = 0) {
    const session = this.getActiveSession();
    const title = this.overlay.querySelector('.drag-drop-overlay__text');
    const hint = this.overlay.querySelector('#dragDropHint');

    if (title) {
      title.textContent = this.t('dropUpload.overlayTitle', 'Drop files to upload');
    }
    if (session?.guest) {
      if (title) title.textContent = this.t('workspace.containerNoUpload', 'Files cannot be dropped into a container. Open the host to upload to it.');
      if (hint) hint.textContent = '';
      return;
    }
    if (hint) {
      if (session) {
        const items = count === 1
          ? this.t('dropUpload.item', '1 item')
          : this.t('dropUpload.items', '{count} items').replace('{count}', () => String(count));
        const target = `${session.username}@${session.host}`;
        hint.textContent = `${count > 0 ? `${items} → ` : ''}${target} — ${this.t('dropUpload.chooseFolder', 'Choose a destination folder after dropping.')}`;
      } else {
        hint.textContent = this.t('dropUpload.noSession', 'Connect to a server first');
      }
    }
  }

  isFileDrag(e) {
    const types = e.dataTransfer?.types;
    return types && types.includes('Files');
  }

  destroy() {
    document.removeEventListener('dragenter', this.handleDragEnter);
    document.removeEventListener('dragleave', this.handleDragLeave);
    document.removeEventListener('dragover', this.handleDragOver);
    document.removeEventListener('drop', this.handleDrop);

    if (this.overlay) {
      this.overlay.remove();
    }
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('DOMContentLoaded', () => {
    window.dragDropManager = new DragDropManager({sessionManager: SessionManager});
    window.dragDropManager.init();
  });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = DragDropManager;
}
