// Formats byte counts for display. Sizes are counted in powers of 1024 and
// labelled with the binary units (KiB, MiB, GiB, TiB), with at most one
// decimal place: 1536 -> "1.5 KiB", 1048576 -> "1 MiB". Missing, zero,
// negative and non-numeric values read as "0 B".
(function(root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.ByteSize = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';
    const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

    function formatBytes(value) {
        const bytes = Number(value);
        if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
        const exponent = Math.min(UNITS.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
        return `${parseFloat((bytes / 1024 ** exponent).toFixed(1))} ${UNITS[exponent]}`;
    }

    return Object.freeze({formatBytes});
}));
