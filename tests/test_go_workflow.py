"""The Go workflow compiles every build of the Go module and runs every test."""

from pathlib import Path
import re

from scripts import go_test_shards as shards
from tests.support import ToolTestCase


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


def _covered(directory, patterns):
    for pattern in patterns:
        path = pattern.removeprefix('./')
        if path.endswith('/...'):
            if directory == path[:-4] or directory.startswith(path[:-3]):
                return True
        elif directory == path:
            return True
    return False


# The test shards of go.yml and tests.yml (scripts/go_test_shards.py).


def _job(name, workflow=GO_WORKFLOW):
    text = workflow.read_text(encoding='utf-8')
    jobs = re.split(r'\n  (?=[a-z][a-z0-9-]*:\n)', '\n' + text.split('\njobs:\n', 1)[1])
    return next(job for job in jobs if job.startswith(f'{name}:\n'))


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


# The realtime load test (internal/realtime/load_test.go).


class GoWorkflowTest(ToolTestCase):
    def test_every_build_tag_is_vetted(self):
        tags = build_tags()
        assert {'e2e', 'lab', 'herdr', 'warpgate', 'container'} <= tags
        assert tags <= vetted_tags(), sorted(tags - vetted_tags())

    def test_every_package_with_e2e_tests_runs_and_is_vetted_in_the_e2e_build(self):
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

    def test_every_shard_runs_in_the_matrix_and_none_is_skipped(self):
        names = []
        for job in (_job('test'), _job('go-slow-tests', GO_WORKFLOW.with_name('tests.yml'))):
            matrix = re.search(r'\n        shard:\n((?:          - [\w-]+\n)+)', job)
            assert matrix, 'the test job needs a matrix of shards'
            names += re.findall(r'- ([\w-]+)', matrix.group(1))
            assert 'fail-fast: false' in job
            assert 'python3 scripts/go_test_shards.py run "$SHARD"' in job
            assert 'continue-on-error' not in job
        # The load test is a step of the checks job.
        assert sorted([*names, 'realtime-load']) == sorted(shards.SHARDS)
        # A skipped job would leave go-gates, and with it all-tests, green
        # without its tests. all-tests itself requires go-slow-tests.
        assert '\n    if:' not in _job('test')

    def test_the_checks_job_proves_the_coverage_and_no_job_tests_outside_the_shards(self):
        checks = _job('checks')
        assert 'python3 scripts/go_test_shards.py check' in checks
        # The load test is the one shard outside the matrix.
        assert 'python3 scripts/go_test_shards.py run realtime-load' in checks
        # -c only builds the bind mount tests, which then run as root; the SMB
        # fork is a module of its own.
        for name in ('checks', 'security', 'test'):
            for line in _job(name).splitlines():
                if 'go test' in line:
                    assert 'go test -c ' in line or line.strip() == 'run: go test -race -count=1 ./...', line

    def test_a_complete_plan_has_no_problems(self):
        assert shards.coverage_problems(*_complete()) == []

    def test_a_group_in_no_shard_is_reported(self):
        plan, groups, package_sets, tests = _complete()
        plan['slow'] = (shards.Run('plain', 'example.com/a', 'slow'),)
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert problems == ['no shard runs e2e example.com/a slow']

    def test_a_missing_part_is_reported(self):
        a = 'example.com/a'
        plan, groups, package_sets, tests = _complete()
        plan['rest'] = (shards.Run('plain', a, None, 1, 2), shards.Run('plain', a, None, 2, 2), shards.Run('e2e', a))
        assert shards.coverage_problems(plan, groups, package_sets, tests) == []
        plan['rest'] = (shards.Run('plain', a, None, 1, 2), shards.Run('e2e', a))
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert problems == [f'the parts of plain {a} rest are incomplete']

    def test_the_parts_run_every_remaining_test_once(self):
        tests = {f'Test{n}' for n in range(8)} | {'TestRotationCrash'}
        parts = [run for run in shards.SHARDS['webssh'] if run.parts > 1]
        taken = [test for run in parts for test in shards.part_of(run, tests)]
        assert sorted(taken) == sorted(tests - {'TestRotationCrash'})

    def test_the_e2e_build_runs_exactly_the_tests_only_it_has(self):
        own = {shards.WEBSSH: {'TestE2ECommand'}, 'example.com/t': {'TestEmit'}}
        command = shards.command(shards.Run('e2e'), {'e2e': own})
        assert command[-4:] == ['-run', '^(TestE2ECommand|TestEmit)$', 'example.com/t', shards.WEBSSH]

    def test_only_pure_computation_is_compiled_without_race_instrumentation(self):
        assert all('argon2' not in package and not package.endswith('/ssh') for package in shards.UNINSTRUMENTED)
        assert not any(package.startswith(shards.MODULE) for package in shards.UNINSTRUMENTED)

    def test_unsplit_packages_in_no_shard_are_reported(self):
        plan, groups, package_sets, tests = _complete()
        plan['packages'] = (shards.Run('plain'),)
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert problems == ['no shard runs the unsplit packages of the e2e build']

    def test_a_run_in_two_shards_is_reported(self):
        plan, groups, package_sets, tests = _complete()
        plan['again'] = (shards.Run('plain', 'example.com/a'),)
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert problems == ['plain example.com/a rest runs in 2 shards: rest, again']

    def test_a_listed_test_the_package_does_not_have_is_reported(self):
        plan, groups, package_sets, tests = _complete()
        groups['example.com/a']['slow'] = ('TestSlow', 'TestRenamed')
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert problems == [
            'example.com/a (plain) has no test TestRenamed for group slow',
            'example.com/a (e2e) has no test TestRenamed for group slow',
        ]

    def test_a_test_in_two_groups_and_a_missing_rest_group_are_reported(self):
        plan, groups, package_sets, tests = _complete()
        groups['example.com/a'] = {'crash': ('TestCrash',), 'slow': ('TestSlow', 'TestCrash')}
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert 'example.com/a has no group for the remaining tests' in problems
        assert 'example.com/a lists TestCrash in crash and slow' in problems

    def test_the_rest_group_skips_exactly_the_listed_tests(self):
        package = shards.LEGACY
        listed = [t for names in shards.GROUPS[package].values() if names for t in names]
        assert shards.selection(package, None) == ['-skip', '^(' + '|'.join(listed) + ')$']
        assert shards.selection(package, 'restore') == ['-run', '^(TestRestorePythonBackupsGolden)$']

    def test_only_the_crash_memory_load_and_exhaustive_groups_run_without_the_race_detector(self):
        assert shards.NO_RACE == {'crash', 'memory', 'load', 'exhaustive'}
        for package, groups in shards.GROUPS.items():
            for group in groups:
                command = shards.command(shards.Run('plain', package, group), {})
                assert ('-race' in command) == (group not in shards.NO_RACE), (package, group)
        unsplit = shards.command(shards.Run('plain'), {'plain': ['example.com/x', shards.LEGACY]})
        assert '-race' in unsplit and unsplit[-1] == 'example.com/x'

    def test_the_shards_test_the_packages_the_other_gates_check(self):
        text = GO_WORKFLOW.read_text(encoding='utf-8')
        patterns = re.search(r'\n  GO_PACKAGES: (.+)\n', text).group(1).split()
        assert tuple(patterns) == shards.PATTERNS['plain']

    def test_a_test_built_only_without_race_must_be_in_a_group_without_it(self):
        plan, groups, package_sets, tests = _complete()
        a = 'example.com/a'
        for build in package_sets:
            tests[a, build, False] = tests[a, build, False] | {'TestMemory'}
        problems = shards.coverage_problems(plan, groups, package_sets, tests)
        assert problems == [f'{a} ({build}) builds TestMemory only without the race detector; '
                            'list it in a group that runs without it' for build in package_sets]
        groups[a]['crash'] = ('TestCrash', 'TestMemory')
        assert shards.coverage_problems(plan, groups, package_sets, tests) == []

    def test_a_test_built_only_without_race_in_an_unsplit_package_is_reported(self):
        plan, groups, package_sets, tests = _complete()
        unsplit = {'plain': {'example.com/b': {'TestOnlyWithoutRace'}}, 'e2e': {}}
        problems = shards.coverage_problems(plan, groups, package_sets, tests, unsplit)
        assert problems == ['example.com/b (plain) builds TestOnlyWithoutRace only without the race detector, '
                            'and the package runs only with it; split the package and list the test in a group '
                            'that runs without it']
        # In a split package the group rules apply instead.
        unsplit = {'plain': {'example.com/a': {'TestCrash'}}}
        assert shards.coverage_problems(plan, groups, package_sets, tests, unsplit) == []

    def test_the_exhaustive_idna_comparisons_run_without_the_race_detector(self):
        source = (ROOT / 'internal' / 'idna2003' / 'race_on_test.go').read_text(encoding='utf-8')
        assert 'const raceEnabled = true' in source
        assert shards.GROUPS[shards.IDNA]['exhaustive'] == ('TestEveryCodePointMatchesPython',)
        where = [name for name, runs in shards.SHARDS.items() if shards.Run('plain', shards.IDNA, 'exhaustive') in runs]
        assert where == ['packages']
        assert '-race' not in shards.command(shards.Run('plain', shards.IDNA, 'exhaustive'), {})

    def test_the_load_test_runs_alone_and_without_the_race_detector(self):
        source = (ROOT / 'internal' / 'realtime' / 'load_test.go').read_text(encoding='utf-8')
        assert source.startswith('//go:build !race\n')
        assert shards.GROUPS[shards.REALTIME]['load'] == ('TestLoad',)
        assert shards.SHARDS['realtime-load'] == (shards.Run('plain', shards.REALTIME, 'load'),)
        # Same sessions and the same echo bound as before the move.
        assert 'n := 500' in source
        assert 'const echoGrace = 30 * time.Second' in source
