/* Click actions for header buttons. This script loads right after the header
 * markup, so its listeners run before listeners added by later scripts, as the
 * former inline handlers did. The called functions are resolved on click. */
(function () {
    'use strict';
    const actions = {
        fileTransferBtn: () => window.openFileManager(),
        mobileToolsAction: () => {
            window.primaryWorkspaceController?.showWorkspaces();
            window.workspaceLayoutController?.setNotesOpen(true, 'user');
        },
        mobileBroadcastAction: () => {
            window.primaryWorkspaceController?.showWorkspaces();
            window.BroadcastInput?.toggle();
        },
        mobileSearchAction: () => {
            window.primaryWorkspaceController?.showWorkspaces();
            window.TerminalSearch?.open();
        },
        mobileTranscriptAction: () => {
            window.primaryWorkspaceController?.showWorkspaces();
            document.getElementById('saveTranscriptBtn').click();
        },
        accountBtnHeader: event => window.toggleAccountDropdownHeader(event),
    };
    Object.entries(actions).forEach(([id, action]) => {
        document.getElementById(id)?.addEventListener('click', action);
    });
})();
