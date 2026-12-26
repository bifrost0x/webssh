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

// Every way a page script turns text into markup or runs it. The browser
// itself reports what this list misses.
const wrapMarkup = 'Wrap the markup in trustedHTML(), or use replaceChildren() to empty an element.';
const wrapScript = 'Name the script through trustedScriptURL().';
// The property of a member expression, written .name or ['name'].
const property = (path, names) => `:matches([${path}.property.name=/^(${names})$/], [${path}.property.value=/^(${names})$/])`;
const markupSinks = [
  [`AssignmentExpression${property('left', 'innerHTML|outerHTML|srcdoc')}:not([operator="="][right.callee.name="trustedHTML"])`, wrapMarkup],
  [`CallExpression${property('callee', 'insertAdjacentHTML')}:not([arguments.1.callee.name="trustedHTML"])`, wrapMarkup],
  [`CallExpression${property('callee', 'setHTMLUnsafe|createContextualFragment|parseFromString|parseHTMLUnsafe')}:not([arguments.0.callee.name="trustedHTML"])`, wrapMarkup],
  [`CallExpression${property('callee', 'write|writeln')}:matches([callee.object.name="document"], [callee.object.property.name="document"]):not([arguments.0.callee.name="trustedHTML"])`, wrapMarkup],
  ['CallExpression[callee.property.name="assign"] > ObjectExpression > Property:matches([key.name=/^(innerHTML|outerHTML|srcdoc)$/], [key.value=/^(innerHTML|outerHTML|srcdoc)$/])', wrapMarkup],
  [`AssignmentExpression[left.object.name=/^(script|scriptElement|scriptTag)$/]${property('left', 'src|text|textContent|innerText')}:not([right.callee.name="trustedScriptURL"])`, wrapScript],
  [`CallExpression${property('callee', 'setAttribute')}[arguments.0.value=/^(srcdoc|on.*)$/i]`, 'Use trustedHTML() for a document and addEventListener() for a handler.'],
  ['CallExpression:matches([callee.name=/^set(Timeout|Interval)$/], [callee.property.name=/^set(Timeout|Interval)$/]):matches([arguments.0.type="Literal"], [arguments.0.type="TemplateLiteral"])', 'Pass a function.'],
].map(([selector, message]) => ({selector, message}));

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
      'no-eval': 'error',
      'no-new-func': 'error',
      'no-restricted-syntax': ['error', ...markupSinks],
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
