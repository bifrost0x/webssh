/* Shows characters that reorder or hide text as visible marks, such as
   [U+202E]. For display only: the true name goes to the server and stays in
   input fields. Right-to-left letters are left alone. The joiners U+200C and
   U+200D belong to Persian, Indic and emoji names; between plain ASCII
   characters they only hide a difference and are marked. */
(function (root) {
    'use strict';

    const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]|(?<=^|[ -~])[\u200c\u200d](?=$|[ -~])/gu;

    function mark(text) {
        return String(text ?? '').replace(HIDDEN, char => `[U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
    }

    // For messages: line breaks stay line breaks.
    const markLines = text => String(text ?? '').split('\n').map(mark).join('\n');

    const api = Object.freeze({ mark, markLines });
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.VisibleText = api;
})(typeof window !== 'undefined' ? window : globalThis);
