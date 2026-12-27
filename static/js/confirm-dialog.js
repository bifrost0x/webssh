/* In-app dialogs in place of the browser's confirm(), prompt() and alert().
   A modal <dialog> follows the theme and language; the safe choice has the
   initial focus, Escape cancels, and the opener gets the focus back.
   ask() resolves true only for the confirming button, choose() the value of
   the chosen button or null, promptText() the entered text or null, and
   notice() once the message is closed. */
(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    if (root && root.document) {
        root.WebSSHConfirm = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    let sequence = 0;

    function translate(key, fallback) {
        return root.i18n?.t?.(key, fallback) ?? fallback;
    }

    // Builds and shows the dialog. buttons: [{value, label, kind}] in footer
    // order, kind 'secondary' (default), 'primary' or 'danger'. focus is the
    // value of the button that gets the initial focus, unless a field does.
    // field: {label, value, placeholder, accepts(text)} adds a text input;
    // a button with submit: true stays disabled until accepts() is true.
    // remember: {label} adds a checkbox; a button then resolves {value, remember},
    // Escape still null. className adds classes for callers and tests.
    function open({title, message = '', buttons, focus, field = null, remember = null, className = ''}) {
        const doc = root.document;
        const previousFocus = doc.activeElement;
        const id = `confirmDialog${++sequence}`;
        const dialog = doc.createElement('dialog');
        dialog.className = className ? `confirm-dialog ${className}` : 'confirm-dialog';
        dialog.setAttribute('aria-labelledby', `${id}Title`);
        const content = doc.createElement('div');
        content.className = 'modal-content';
        const heading = doc.createElement('h3');
        heading.id = `${id}Title`;
        heading.textContent = title || message;
        content.append(heading);
        if (title && message) {
            const body = doc.createElement('p');
            body.id = `${id}Message`;
            body.textContent = message;
            dialog.setAttribute('aria-describedby', body.id);
            content.append(body);
        }
        let input = null;
        if (field) {
            const label = doc.createElement('label');
            label.className = 'confirm-dialog-field';
            label.htmlFor = `${id}Field`;
            const caption = doc.createElement('span');
            caption.textContent = field.label || '';
            input = doc.createElement('input');
            input.type = 'text';
            input.id = `${id}Field`;
            input.className = 'form-control';
            input.autocomplete = 'off';
            input.spellcheck = false;
            input.value = field.value || '';
            if (field.placeholder) input.placeholder = field.placeholder;
            label.append(caption, input);
            content.append(label);
        }
        let check = null;
        if (remember) {
            const label = doc.createElement('label');
            label.className = 'confirm-dialog-remember';
            check = doc.createElement('input');
            check.type = 'checkbox';
            const caption = doc.createElement('span');
            caption.textContent = remember.label || '';
            label.append(check, caption);
            content.append(label);
        }
        const footer = doc.createElement('div');
        footer.className = 'modal-footer';
        const elements = buttons.map(spec => {
            const button = doc.createElement('button');
            button.type = 'button';
            button.className = `btn btn-${spec.kind || 'secondary'}`;
            button.textContent = spec.label;
            footer.append(button);
            return {spec, button};
        });
        content.append(footer);
        dialog.append(content);
        // First in the page, like every modal dialog: Bitwarden keeps its menu last in
        // the page and moves the element behind it, and a moved dialog stops being modal.
        doc.body.prepend(dialog);
        const accepts = () => !field?.accepts || field.accepts(input.value);
        const syncSubmit = () => {
            for (const {spec, button} of elements) {
                if (spec.submit) button.disabled = !accepts();
            }
        };
        syncSubmit();
        return new Promise(resolve => {
            let done = false;
            // An Escape that asked for the dialog (closing an editor, say) would
            // also cancel it at once; only a later close request cancels. A key
            // pressed after the dialog opened is such a request even when the
            // timer below has not run yet, which happens on a busy page: input
            // runs ahead of timers there. The key that opened the dialog is
            // already past this listener.
            let armed = false;
            const arm = () => { armed = true; };
            root.setTimeout(arm, 0);
            root.addEventListener('keydown', arm, {capture: true});
            const finish = result => {
                if (done) return;
                done = true;
                root.removeEventListener('keydown', arm, {capture: true});
                dialog.close();
                dialog.remove();
                previousFocus?.focus?.({preventScroll: true});
                resolve(result);
            };
            const valueOf = spec => spec.submit && input ? input.value : spec.value;
            const answer = spec => (check ? {value: valueOf(spec), remember: check.checked} : valueOf(spec));
            for (const {spec, button} of elements) {
                button.addEventListener('click', () => finish(answer(spec)));
            }
            if (input) {
                input.addEventListener('input', syncSubmit);
                input.addEventListener('keydown', event => {
                    if (event.key !== 'Enter' || event.isComposing) return;
                    event.preventDefault();
                    const submit = elements.find(item => item.spec.submit);
                    if (submit && !submit.button.disabled) finish(valueOf(submit.spec));
                });
            }
            dialog.addEventListener('cancel', event => {
                event.preventDefault();
                if (armed) finish(null);
            });
            dialog.addEventListener('close', () => finish(null));
            // The dialog owns its keys while the page behind it stays open.
            dialog.addEventListener('keydown', event => {
                event.stopPropagation();
                // The Enter that opened the dialog, still held down, is no answer.
                if (event.repeat && event.key === 'Enter') event.preventDefault();
            });
            dialog.showModal();
            if (input) input.focus();
            else (elements.find(item => item.spec.value === focus) || elements[0])?.button.focus();
        });
    }

    // title is the question; message adds what follows from it. A caller
    // with a single sentence passes it as title.
    async function ask({title, message = '', confirmLabel, cancelLabel, danger = true} = {}) {
        const result = await open({
            title, message, focus: false,
            buttons: [
                {value: false, label: cancelLabel || translate('common.cancel', 'Cancel')},
                {value: true, label: confirmLabel || translate('common.confirm', 'Confirm'), kind: danger ? 'danger' : 'primary'},
            ],
        });
        return result === true;
    }

    // choices: [{value, label, kind}] in footer order; the first has the
    // focus unless focus names another value. Escape resolves null. With
    // remember: {label} a checkbox follows the message and a button resolves
    // {value, remember}.
    function choose({title, message = '', choices = [], focus, remember = null, className = ''} = {}) {
        return open({title, message, className, remember, focus: focus === undefined ? choices[0]?.value : focus, buttons: choices});
    }

    // A text input in place of prompt(). expected, when set, keeps the
    // confirming button disabled until the input matches it exactly, for
    // "type the name to confirm" checks; the server checks it again.
    function promptText({title, message = '', label = '', placeholder = '', value = '', expected, confirmLabel, cancelLabel, danger = false} = {}) {
        return open({
            title, message,
            field: {label, placeholder, value, accepts: text => expected === undefined ? text.trim() !== '' : text === expected},
            buttons: [
                {value: null, label: cancelLabel || translate('common.cancel', 'Cancel')},
                {submit: true, label: confirmLabel || translate('common.confirm', 'Confirm'), kind: danger ? 'danger' : 'primary'},
            ],
        });
    }

    // A message with a single button, in place of alert().
    async function notice({title, message = '', closeLabel} = {}) {
        await open({title, message, buttons: [{value: true, label: closeLabel || translate('common.close', 'Close'), kind: 'primary'}]});
    }

    return {ask, choose, promptText, notice};
}));
