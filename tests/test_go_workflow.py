"""The Go workflow compiles every build of the Go module and runs every test."""

from pathlib import Path
import re

from scripts import go_test_shards as shards


ROOT = Path(__file__).resolve().parents[1]
GO_WORKFLOW = ROOT / '.github' / 'workflows' / 'go.yml'
# Tags that select a platform, the race detector or a development source of
# the web assets; the plain build covers them.
NOT_A_BUILD = {'linux', 'race', 'devfs'}
BUILD_LINE = re.compile(r'^//go:build (.+)$', re.MULTILINE)


def build_tags():
    tags = set()
    for source in [*ROOT.glob('cmd/**/*.go'), *ROOT.glob('internal/**/*.go')]:
        if 'webassets' in source.parts:
            continue
        for expression in BUILD_LINE.findall(source.read_text(encoding='utf-8')):
            tags.update(re.findall(r'(?<![!\w])(\w+)', expression))
    return tags - NOT_A_BUILD


def vetted_tags():
    text = GO_WORKFLOW.read_text(encoding='utf-8')
    tags = set()
    for line in text.splitlines():
        if 'go vet' in line:
            tags.update(re.findall(r'-tags\s+"?(\w+)', line))
    # A step that vets several builds in a loop: for tags in a b; do go vet -tags "$tags" ...
    for loop in re.finditer(r'for tags in ([\w ]+); do\n(?:\s*#[^\n]*\n)?\s*go vet -tags "\$tags"', text):
        tags.update(loop.group(1).split())
    return tags


def test_every_build_tag_is_vetted():
    tags = build_tags()
    assert {'e2e', 'lab', 'herdr', 'warpgate', 'container'} <= tags
    assert tags <= vetted_tags(), sorted(tags - vetted_tags())


def _covered(directory, patterns):
    for pattern in patterns:
        path = pattern.removeprefix('./')
        if path.endswith('/...'):
            if directory == path[:-4] or directory.startswith(path[:-3]):
                return True
        elif directory == path:
            return True
    return False


def test_every_package_with_e2e_tests_runs_and_is_vetted_in_the_e2e_build():
    directories = set()
    for source in [*ROOT.glob('cmd/**/*_test.go'), *ROOT.glob('internal/**/*_test.go')]:
        for expression in BUILD_LINE.findall(source.read_text(encoding='utf-8')):
            if re.search(r'(?<![!\w])e2e\b', expression):
                directories.add(source.parent.relative_to(ROOT).as_posix())
    assert {'internal/terminal', 'internal/files/sftp'} <= directories
    missing = sorted(d for d in directories if not _covered(d, shards.PATTERNS['e2e']))
    assert not missing, missing
    for workflow in (GO_WORKFLOW, GO_WORKFLOW.with_name('go-cache.yml')):
        vet = re.findall(r'go vet -tags e2e (.+)', workflow.read_text(encoding='utf-8'))
        assert [tuple(line.split()) for line in vet] == [shards.PATTERNS['e2e']], workflow.name


# The test shards of go.yml (scripts/go_test_shards.py).


def _job(name):
    text = GO_WORKFLOW.read_text(encoding='utf-8')
    jobs = re.split(r'\n  (?=[a-z][a-z0-9-]*:\n)', '\n' + text.split('\njobs:\n', 1)[1])
    return next(job for job in jobs if job.startswith(f'{name}:\n'))


def test_every_shard_runs_in_the_matrix_and_none_is_skipped():
    job = _job('test')
    matrix = re.search(r'\n        shard:\n((?:          - [\w-]+\n)+)', job)
    assert matrix, 'the test job needs a matrix of shards'
    assert re.findall(r'- ([\w-]+)', matrix.group(1)) == list(shards.SHARDS)
    assert 'fail-fast: false' in job
    assert 'python3 scripts/go_test_shards.py run "$SHARD"' in job
    # A skipped or tolerated job would leave go-gates, and with it
    # all-tests, green without its tests.
    assert '\n    if:' not in job and 'continue-on-error' not in job


def test_the_checks_job_proves_the_coverage_and_no_job_tests_outside_the_shards():
    assert 'python3 scripts/go_test_shards.py check' in _job('checks')
    for name in ('build', 'checks', 'security', 'test'):
        assert 'go test' not in _job(name), name


def _complete():
    a, b = 'example.com/a', 'example.com/b'
    groups = {a: {'crash': ('TestCrash',), 'slow': ('TestSlow',), None: None}}
    package_sets = {'plain': {a, b}, 'e2e': {a}}
    tests = {(a, build, race): {'TestCrash', 'TestSlow', 'TestOther'}
             for build in package_sets for race in (True, False)}
    plan = {
        'packages': (shards.Run('plain'), shards.Run('e2e')),
        'crash': (shards.Run('plain', a, 'crash'), shards.Run('e2e', a, 'crash')),
        'slow': (shards.Run('plain', a, 'slow'), shards.Run('e2e', a, 'slow')),
        'rest': (shards.Run('plain', a), shards.Run('e2e', a)),
    }
    return plan, groups, package_sets, tests


def test_a_complete_plan_has_no_problems():
    assert shards.coverage_problems(*_complete()) == []


def test_a_group_in_no_shard_is_reported():
    plan, groups, package_sets, tests = _complete()
    plan['slow'] = (shards.Run('plain', 'example.com/a', 'slow'),)
    problems = shards.coverage_problems(plan, groups, package_sets, tests)
    assert problems == ['no shard runs e2e example.com/a slow']


def test_unsplit_packages_in_no_shard_are_reported():
    plan, groups, package_sets, tests = _complete()
    plan['packages'] = (shards.Run('plain'),)
    problems = shards.coverage_problems(plan, groups, package_sets, tests)
    assert problems == ['no shard runs the unsplit packages of the e2e build']


def test_a_run_in_two_shards_is_reported():
    plan, groups, package_sets, tests = _complete()
    plan['again'] = (shards.Run('plain', 'example.com/a'),)
    problems = shards.coverage_problems(plan, groups, package_sets, tests)
    assert problems == ['plain example.com/a rest runs in 2 shards: rest, again']


def test_a_listed_test_the_package_does_not_have_is_reported():
    plan, groups, package_sets, tests = _complete()
    groups['example.com/a']['slow'] = ('TestSlow', 'TestRenamed')
    problems = shards.coverage_problems(plan, groups, package_sets, tests)
    assert problems == [
        'example.com/a (plain) has no test TestRenamed for group slow',
        'example.com/a (e2e) has no test TestRenamed for group slow',
    ]


def test_a_test_in_two_groups_and_a_missing_rest_group_are_reported():
    plan, groups, package_sets, tests = _complete()
    groups['example.com/a'] = {'crash': ('TestCrash',), 'slow': ('TestSlow', 'TestCrash')}
    problems = shards.coverage_problems(plan, groups, package_sets, tests)
    assert 'example.com/a has no group for the remaining tests' in problems
    assert 'example.com/a lists TestCrash in crash and slow' in problems


def test_the_rest_group_skips_exactly_the_listed_tests():
    package = shards.LEGACY
    listed = [t for names in shards.GROUPS[package].values() if names for t in names]
    assert shards.selection(package, None) == ['-skip', '^(' + '|'.join(listed) + ')$']
    assert shards.selection(package, 'restore') == ['-run', '^(TestRestorePythonBackupsGolden)$']


def test_only_the_crash_memory_load_and_exhaustive_groups_run_without_the_race_detector():
    assert shards.NO_RACE == {'crash', 'memory', 'load', 'exhaustive'}
    for package, groups in shards.GROUPS.items():
        for group in groups:
            command = shards.command(shards.Run('plain', package, group), {})
            assert ('-race' in command) == (group not in shards.NO_RACE), (package, group)
    unsplit = shards.command(shards.Run('plain'), {'plain': ['example.com/x', shards.LEGACY]})
    assert '-race' in unsplit and unsplit[-1] == 'example.com/x'


def test_the_shards_test_the_packages_the_other_gates_check():
    text = GO_WORKFLOW.read_text(encoding='utf-8')
    patterns = re.search(r'\n  GO_PACKAGES: (.+)\n', text).group(1).split()
    assert tuple(patterns) == shards.PATTERNS['plain']


def test_a_test_built_only_without_race_must_be_in_a_group_without_it():
    plan, groups, package_sets, tests = _complete()
    a = 'example.com/a'
    for build in package_sets:
        tests[a, build, False] = tests[a, build, False] | {'TestMemory'}
    problems = shards.coverage_problems(plan, groups, package_sets, tests)
    assert problems == [f'{a} ({build}) builds TestMemory only without the race detector; '
                        'list it in a group that runs without it' for build in package_sets]
    groups[a]['crash'] = ('TestCrash', 'TestMemory')
    assert shards.coverage_problems(plan, groups, package_sets, tests) == []


def test_a_test_built_only_without_race_in_an_unsplit_package_is_reported():
    plan, groups, package_sets, tests = _complete()
    unsplit = {'plain': {'example.com/b': {'TestOnlyWithoutRace'}}, 'e2e': {}}
    problems = shards.coverage_problems(plan, groups, package_sets, tests, unsplit)
    assert problems == ['example.com/b (plain) builds TestOnlyWithoutRace only without the race detector, '
                        'and the package runs only with it; split the package and list the test in a group '
                        'that runs without it']
    # In a split package the group rules apply instead.
    unsplit = {'plain': {'example.com/a': {'TestCrash'}}}
    assert shards.coverage_problems(plan, groups, package_sets, tests, unsplit) == []


def test_the_exhaustive_idna_comparisons_run_without_the_race_detector():
    source = (ROOT / 'internal' / 'idna2003' / 'race_on_test.go').read_text(encoding='utf-8')
    assert 'const raceEnabled = true' in source
    assert shards.GROUPS[shards.IDNA]['exhaustive'] == ('TestEveryCodePointMatchesPython',)
    where = [name for name, runs in shards.SHARDS.items() if shards.Run('plain', shards.IDNA, 'exhaustive') in runs]
    assert where == ['packages']
    assert '-race' not in shards.command(shards.Run('plain', shards.IDNA, 'exhaustive'), {})


# The realtime load test (internal/realtime/load_test.go).


def test_the_load_test_runs_alone_and_without_the_race_detector():
    source = (ROOT / 'internal' / 'realtime' / 'load_test.go').read_text(encoding='utf-8')
    assert source.startswith('//go:build !race\n')
    assert shards.GROUPS[shards.REALTIME]['load'] == ('TestLoad',)
    assert shards.SHARDS['realtime-load'] == (shards.Run('plain', shards.REALTIME, 'load'),)
    # Same sessions and the same echo bound as before the move.
    assert 'n := 500' in source
    assert 'const echoGrace = 30 * time.Second' in source


# Every Go job runs once per event: pull requests into main, pushes to main
# and version tags reach go.yml only through tests.yml.

WORKFLOWS = ROOT / '.github' / 'workflows'


def _triggers(text):
    block = re.search(r'\non:\n((?:  .*\n|\n)+?)(?=\S)', text).group(1)
    return re.findall(r'^  ([a-z_]+):', block, re.MULTILINE)


def test_go_workflow_starts_only_when_called():
    assert _triggers(GO_WORKFLOW.read_text(encoding='utf-8')) == ['workflow_call', 'workflow_dispatch']
    callers = [path.name for path in WORKFLOWS.glob('*.yml')
               if 'uses: ./.github/workflows/go.yml' in path.read_text(encoding='utf-8')]
    assert callers == ['tests.yml']
    tests = (WORKFLOWS / 'tests.yml').read_text(encoding='utf-8')
    assert tests.count('uses: ./.github/workflows/go.yml') == 1
    assert _triggers(tests) == ['pull_request', 'workflow_call', 'workflow_dispatch']
    assert '  pull_request:\n    branches: [main]\n' in tests
    all_tests = re.search(r'\n  all-tests:\n    needs: \[([^]]+)\]', tests).group(1)
    assert 'go-gates' in [n.strip() for n in all_tests.split(',')]


def test_go_cache_workflow_only_builds_with_the_environment_of_go_yml():
    cache = (WORKFLOWS / 'go-cache.yml').read_text(encoding='utf-8')
    go = GO_WORKFLOW.read_text(encoding='utf-8')
    assert _triggers(cache) == ['push', 'workflow_dispatch']
    assert '  push:\n    branches: [main]\n' in cache
    assert 'go test' not in cache
    for name in ('GO_PACKAGES', 'GOTOOLCHAIN', 'GOFLAGS', 'GOWORK', 'GO_CACHE_PREFIX'):
        pattern = rf'\n  {name}: (.+)\n'
        assert re.search(pattern, cache).group(1) == re.search(pattern, go).group(1), name
    paths = r'\n  GO_CACHE_PATHS: \|\n((?:    .+\n)+)'
    assert re.search(paths, cache).group(1) == re.search(paths, go).group(1)
    key = "key: ${{ env.GO_CACHE_PREFIX }}${{ steps.setup-go.outputs.go-version }}-${{ hashFiles('go.sum') }}"
    assert key in go and key in cache
    assert 'actions/cache/save' in cache and 'actions/cache/save' not in go


def test_the_smb_fork_runs_the_security_scanners_of_the_module():
    job = _job('smb-fork')
    assert 'working-directory: third_party/go-smb2' in job
    assert 'go install "github.com/securego/gosec/v2/cmd/gosec@$GOSEC_VERSION"' in job
    assert 'go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"' in job
    assert 'for target in linux/amd64 linux/arm64; do' in job
    assert 'GOOS="${target%/*}" GOARCH="${target#*/}" govulncheck ./...' in job
    # Only the integer-conversion rule is left out; every other finding
    # needs a reasoned annotation in the fork.
    assert re.search(r'^\s+run: gosec -quiet -exclude=G115 \./\.\.\.$', job, re.MULTILINE)
