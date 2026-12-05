const test = require('node:test');
const assert = require('node:assert/strict');
const helpers = require('../../static/js/customer-workflows.js');
test('preset layout preserves existing assigned sessions and never connects', () => {
    assert.deepEqual(helpers.layoutAssignments(1, ['a', 'b'], 2), {layout: 2, assignments: ['a', 'b']});
    assert.deepEqual(helpers.layoutAssignments(4, ['a', null], 2), {layout: 4, assignments: ['a', null, null, null]});
});
test('single-pane presets shrink an empty quad layout', () => {
    assert.deepEqual(helpers.layoutAssignments(1, [null, null, null, null], 4), {
        layout: 1, assignments: [null]
    });
});
test('smaller presets compact occupied later panes without losing sessions', () => {
    assert.deepEqual(helpers.layoutAssignments(1, [null, null, null, 'a'], 4), {
        layout: 1, assignments: ['a']
    });
    assert.deepEqual(helpers.layoutAssignments(1, [null, 'a', null, 'b'], 4), {
        layout: 2, assignments: ['a', 'b']
    });
    assert.deepEqual(helpers.layoutAssignments(2, ['a', null, 'b', 'c'], 4), {
        layout: 4, assignments: ['a', null, 'b', 'c']
    });
});
test('failure advice never recommends retry for ambiguous or permission failures', () => {
    assert.equal(helpers.adviceKey('PERMISSION_DENIED'), 'permission');
    assert.equal(helpers.adviceKey('OUTCOME_UNKNOWN'), 'unknown');
    assert.equal(helpers.adviceKey('CONFLICT'), 'conflict');
    assert.equal(helpers.adviceKey('SOURCE_UNAVAILABLE'), 'source');
});
test('metadata preset identifiers also work on HTTP homelab origins without randomUUID',()=>{
 assert.match(helpers.presetId({}),/^preset_[a-z0-9]+_[a-z0-9]+$/);
 assert.equal(helpers.presetId({randomUUID:()=> 'provided-uuid'}),'provided-uuid');
});
test('a failure with a reason gets advice for that reason; admins see the settings', () => {
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'read_only'), 'readOnly');
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'read_only', true), 'readOnly');
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'no_space'), 'noSpace');
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'write_refused'), 'writeRefused');
    assert.equal(helpers.adviceKey('PERMISSION_DENIED', 'read_only'), 'readOnly');
    for (const [reason, key] of [['proxy_size', 'proxySize'], ['proxy_unavailable', 'proxyUnavailable'],
        ['interrupted', 'interrupted'], ['transfer_quota', 'transferQuota'], ['length_required', 'lengthRequired']]) {
        assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', reason), key);
        assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', reason, true), key + 'Admin');
    }
    // A refused copy wrote nothing: no advice about partial results.
    assert.equal(helpers.adviceKey('CONFLICT', 'case_collision'), 'caseCollision');
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'overlap', true), 'overlap');
    assert.equal(helpers.adviceKey('LIMIT_EXCEEDED'), 'limit');
    assert.equal(helpers.adviceKey('LIMIT_EXCEEDED', null, true), 'limitAdmin');
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'constructor'), 'failure');
    assert.equal(helpers.adviceKey('TRANSFER_UNAVAILABLE', 'x', true), 'failure');
});
test('every advice key has a text in every language', () => {
    const fs = require('node:fs');
    const vm = require('node:vm');
    const added = {};
    const window = {i18n: {registerLocales: locales => Object.assign(added, locales)}};
    for (const language of ['de', 'en', 'es', 'fr', 'vi', 'zh']) {
        vm.runInNewContext(fs.readFileSync(require.resolve(`../../static/js/i18n/${language}.js`), 'utf8'), {window});
    }
    const keys = ['readOnly', 'noSpace', 'writeRefused', 'proxySize', 'proxySizeAdmin', 'proxyUnavailable', 'proxyUnavailableAdmin',
        'interrupted', 'interruptedAdmin', 'transferQuota', 'transferQuotaAdmin', 'lengthRequired', 'lengthRequiredAdmin', 'limit', 'limitAdmin', 'caseCollision', 'overlap'];
    assert.deepEqual(Object.keys(added).sort(), ['de', 'en', 'es', 'fr', 'vi', 'zh']);
    for (const [language, values] of Object.entries(added)) {
        for (const key of keys) assert.ok(values['customer.' + key], `${language}: customer.${key}`);
        for (const key of keys.filter(k => !k.endsWith('Admin'))) {
            assert.doesNotMatch(values['customer.' + key], /MAX_|QUOTA_|client_max_body_size|readTimeout/, `${language}: ${key} names a setting`);
        }
    }
});
