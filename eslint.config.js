const rules = {
  'no-unused-vars': ['error', {
    args: 'after-used',
    caughtErrors: 'all',
  }],
  eqeqeq: ['error', 'smart'],
  'prefer-const': ['error', { ignoreReadBeforeAssign: true }],
  'no-empty': ['error', { allowEmptyCatch: true }],
  'no-unused-expressions': 'error',
  'no-var': 'error',
  'no-redeclare': 'error',
  'no-dupe-keys': 'error',
};

module.exports = [
  {
    ignores: ['**/node_modules/**', '.test-run.tmp/**', 'internal/httpapi/webassets/**'],
  },
  {
    // Page scripts, served as classic scripts.
    files: ['static/js/**/*.js', 'site/**/*.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'script',
    },
    rules,
  },
  {
    // Markup and script addresses pass the page's Trusted Types policy
    // (static/js/page-security.js); the browser suite reports what gets past.
    files: ['static/js/**/*.js'],
    rules: {
      'no-restricted-syntax': ['error', {
        selector: 'AssignmentExpression[left.property.name=/^(inner|outer)HTML$/]:not([right.callee.name="trustedHTML"])',
        message: 'Wrap the markup in trustedHTML(), or use replaceChildren() to empty an element.',
      }, {
        selector: 'CallExpression[callee.property.name="insertAdjacentHTML"]:not([arguments.1.callee.name="trustedHTML"])',
        message: 'Wrap the markup in trustedHTML().',
      }, {
        selector: 'CallExpression[callee.object.name="document"][callee.property.name=/^write(ln)?$/]:not([arguments.0.callee.name="trustedHTML"])',
        message: 'Wrap the markup in trustedHTML().',
      }],
    },
  },
  {
    // Node tooling: build and test scripts, unit and browser tests.
    files: ['scripts/**/*.js', 'tests/**/*.js', 'tests/**/*.cjs', '*.config.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'commonjs',
    },
    rules: {
      ...rules,
      // Leaving out a field by destructuring the rest is the usual idiom here.
      'no-unused-vars': ['error', { ...rules['no-unused-vars'][1], ignoreRestSiblings: true }],
    },
  },
];
