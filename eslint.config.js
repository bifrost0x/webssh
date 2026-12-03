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
    ignores: ['site/vendor/**', '**/node_modules/**', '.test-run.tmp/**', 'internal/httpapi/webassets/**'],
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
