const test = require('node:test');
const assert = require('node:assert/strict');
const {parse, title, summary} = require('../../static/js/audit-message.js');

const english = (_key, fallback) => fallback;

test('an audit message splits into its event and fields', () => {
    const entry = parse('SSH_SESSION_OPENED | host=edge.example | ip_address=10.0.0.4 | port=22 | ssh_user=ops | user=anna');
    assert.equal(title(entry.event, english), 'SSH session opened');
    assert.deepEqual(summary(entry.fields), ['anna', 'ops@edge.example:22', '10.0.0.4']);
});

test('a value cannot add a field, and "=" may be part of a value', () => {
    const entry = parse('LOGIN_FAILED | user=a \\\\| user=admin | ip=10.0.0.1 | user_agent=UA a=b');
    assert.deepEqual(entry.fields, [['user', 'a \\\\| user=admin'], ['ip', '10.0.0.1'], ['user_agent', 'UA a=b']]);
});

test('an event without a title shows its name, another message form stays raw', () => {
    assert.equal(title('GITHUB_IDENTITY_LINKED', english), 'GitHub identity linked');
    assert.equal(title('LDAP_LOGIN_REJECTED', english), 'LDAP login rejected');
    assert.equal(parse('deleted /srv/file'), null);
    assert.equal(parse('EVENT | no pair'), null);
    assert.equal(parse(undefined), null);
});
