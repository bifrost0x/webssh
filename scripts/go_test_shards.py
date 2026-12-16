#!/usr/bin/env python3
"""Run one shard of the Go test suite, and prove that the shards cover it.

The suite is split so that the shards run in parallel CI jobs (go.yml). Most packages
run together in one shard. The two slow packages and internal/realtime are
split by top-level test: each listed group runs in its own shard, and the
group without a list takes every other test of the package, so a new test
always runs somewhere.

The crash groups kill a helper process with SIGKILL at every step of the
migration, the restore and the key rotation. The helper is the test binary
itself and dies before the race detector could report anything; the checks
after the crash (state, restart, unchanged legacy data) run code that the
race-tested groups cover as well. The crash groups therefore run without the
race detector, which dominated their run time.

The realtime load test is built only without the race detector (see its
file) and is a shard of its own, so that no other package competes with its
500 sessions for the runner's cores. It takes seconds, so CI runs it as a step
of the job checks.

cmd/webssh runs its remaining tests one after another, so they are split
into parts that run side by side in one shard.

The exhaustive IDNA comparisons skip themselves under the race detector,
where they would take twenty times as long; their group runs without it.

A test that is built only without the race detector must be in a group
that runs without it. The check also covers the packages that are not
split: such a test there would never run, since they run with the race
detector only.

    go_test_shards.py run <shard>   run the shard
    go_test_shards.py check         fail unless every test runs in a shard
"""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys
import threading


ROOT = Path(__file__).resolve().parents[1]
MODULE = 'github.com/bifrost0x/webssh'
LEGACY = MODULE + '/internal/migrate/legacy'
WEBSSH = MODULE + '/cmd/webssh'
REALTIME = MODULE + '/internal/realtime'
IDNA = MODULE + '/internal/idna2003'

# The package patterns of every build. "./..." would include Go files a
# local npm install puts under node_modules (see go.yml).
PATTERNS = {
    'plain': ('./cmd/...', './internal/...'),
    'e2e': ('./cmd/...', './internal/e2eseed', './internal/terminal', './internal/files/sftp'),
}
TAGS = {'plain': '', 'e2e': 'e2e'}

# Top-level tests (with their subtests) per group. The group None runs every
# test of the package that no other group lists.
GROUPS = {
    LEGACY: {
        'crash': (
            'TestCrashHelper', 'TestCrashDuringMigration', 'TestCrashDuringReplace',
            'TestCrashDuringPurge', 'TestWALHelper', 'TestReplaceKeepsWALContent',
            'TestTempHelper', 'TestKilledHelperLeavesNothingBehind',
            'TestMigrationCrashHelper', 'TestMigrationCrashInEveryStep',
            'TestAutomationCrashHelper', 'TestAutomationCrashInStep',
            'TestCommandsCrashHelper', 'TestCommandsCrashInStep',
            'TestOIDCCrashHelper', 'TestOIDCCrashInStep',
            'TestSchedulesCrashHelper', 'TestSchedulesCrashInStep',
        ),
        'step-failure': ('TestMigrationFailureInEveryStepLeavesNothing',),
        'restore': ('TestRestorePythonBackupsGolden',),
        'verification': (
            'TestMigrationVerificationDetectsTampering', 'TestMigrationGoldenAccounts', 'TestGoldenUsers',
            'TestMigrationNegativeCases',
        ),
        None: None,
    },
    WEBSSH: {
        'crash': (
            'TestFullMigrationCrashHelper', 'TestBuildCrashInEveryStep',
            'TestResealCrashHelper', 'TestResealCrash',
            'TestRotationCrashHelper', 'TestRotationCrash',
        ),
        # Built only without the race detector, which multiplies the
        # memory it measures.
        'memory': ('TestFullMigrationMemoryHelper', 'TestBuildMigrationMemoryWithLargeStores'),
        'restore': (
            'TestBuildRestoresPythonBackupsThroughTheMigration',
            'TestBuildPurgesEveryGoldenDataDir', 'TestBuildWayBackToPython',
        ),
        'golden': (
            'TestBuildMigratesEveryGoldenDataDir', 'TestRestoreBesideLegacyDataKeepsTheSecret',
            'TestBuildMigrationShowsWhatPythonShows', 'TestRestoreRefusesArchiveWithTriggers',
            'TestOnlineRestoreOnAnotherHostKeepsSignInAndTOTP', 'TestCLIMatchesPython',
        ),
        None: None,
    },
    REALTIME: {
        'load': ('TestLoad',),
        None: None,
    },
    IDNA: {
        'exhaustive': ('TestEveryCodePointMatchesPython',),
        None: None,
    },
}
NO_RACE = frozenset({'crash', 'memory', 'load', 'exhaustive'})

# The key derivations of the race-tested builds are compiled without race
# instrumentation, which slows their loops down ten to thirty times and took
# most of the time of the tests that check real password hashes. Only
# packages that start no goroutine and share no state belong here: without
# the instrumentation of argon2, which does start some, the detector reports
# races that do not exist. Callers stay instrumented.
UNINSTRUMENTED = (
    'golang.org/x/crypto/blowfish',
    'golang.org/x/crypto/pbkdf2',
    'golang.org/x/crypto/scrypt',
    'golang.org/x/crypto/ssh/internal/bcrypt_pbkdf',
    'crypto/internal/fips140/hmac',
    'crypto/internal/fips140/pbkdf2',
    'crypto/internal/fips140/sha256',
    'crypto/internal/fips140/sha512',
)
RACE = ('-race', *(f'-gcflags={package}=-race=false' for package in UNINSTRUMENTED))


@dataclass(frozen=True)
class Run:
    """One go test invocation: a build, a package (None: every package that
    is not split) and a group of that package. The remaining tests of a
    package that runs them one after another can be split into parts."""

    build: str
    package: str | None = None
    group: str | None = None
    part: int = 1
    parts: int = 1


# The runs of one shard start at the same time and share the cores of one
# runner. Each shard takes about two minutes; more shards would only wait
# for a free runner.
SHARDS = {
    'packages': (
        Run('plain'), Run('e2e'), Run('plain', REALTIME), Run('plain', IDNA), Run('plain', IDNA, 'exhaustive'),
    ),
    'webssh': (
        Run('plain', WEBSSH, None, 1, 3), Run('plain', WEBSSH, None, 2, 3), Run('plain', WEBSSH, None, 3, 3),
        Run('plain', WEBSSH, 'golden'), Run('plain', WEBSSH, 'restore'),
    ),
    'legacy': (
        Run('plain', LEGACY), Run('plain', LEGACY, 'restore'), Run('plain', LEGACY, 'verification'),
    ),
    'crash': (
        Run('plain', LEGACY, 'crash'), Run('plain', LEGACY, 'step-failure'),
        Run('plain', WEBSSH, 'crash'), Run('plain', WEBSSH, 'memory'),
    ),
    'realtime-load': (Run('plain', REALTIME, 'load'),),
}


def anchored(names):
    return '^(' + '|'.join(names) + ')$'


def selection(package, group):
    """The -run or -skip arguments that select a group of a split package."""
    groups = GROUPS[package]
    if group is not None:
        return ['-run', anchored(groups[group])]
    listed = [name for names in groups.values() if names for name in names]
    return ['-skip', anchored(listed)]


def go(*args, capture=False):
    result = subprocess.run(['go', *args], cwd=ROOT, check=False, text=True,
                            capture_output=capture)
    if capture and result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit(f'go {" ".join(args)} failed')
    return result


def packages(build):
    out = go('list', '-tags', TAGS[build], *PATTERNS[build], capture=True).stdout
    return out.split()


def command(run, all_packages):
    race = run.group not in NO_RACE
    args = ['test', '-count=1', '-timeout', '30m', '-p', str(os.cpu_count() or 1)]
    if race:
        args += RACE
    if TAGS[run.build]:
        args += ['-tags', TAGS[run.build]]
    if run.build == 'e2e':
        own = all_packages['e2e']
        return args + ['-run', anchored(sorted(set().union(*own.values())))] + sorted(own)
    if run.package is None:
        targets = [p for p in all_packages[run.build] if p not in GROUPS]
        if not targets:
            return None
        return args + targets
    if run.parts > 1:
        return args + ['-run', anchored(part_of(run, all_packages['tests', run.package]))] + [run.package]
    return args + selection(run.package, run.group) + [run.package]


def part_of(run, tests):
    """Every parts-th of the tests no group lists, by name."""
    listed = {name for names in GROUPS.get(run.package, {}).values() for name in names or ()}
    return sorted(tests - listed)[run.part - 1::run.parts]


def describe(run):
    part = f' part {run.part} of {run.parts}' if run.parts > 1 else ''
    return f'{run.build} {run.package or "unsplit packages"} {run.group or "rest"}{part}'


def run_shard(name):
    runs = SHARDS[name]
    all_packages = {build: e2e_tests() if build == 'e2e' else packages(build) for build in {r.build for r in runs}}
    for package in {run.package for run in runs if run.parts > 1}:
        all_packages['tests', package] = listed_tests(package, 'plain', race=True)
    commands = [(run, command(run, all_packages)) for run in runs]
    results = {}

    def execute(run, args):
        results[run] = subprocess.run(['go', *args], cwd=ROOT, check=False, text=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    threads = []
    for run, args in commands:
        if args is None:
            print(f'{describe(run)}: no packages')
            continue
        print(f'{describe(run)}: go {" ".join(args)}', flush=True)
        thread = threading.Thread(target=execute, args=(run, args))
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()
    failed = []
    for run, args in commands:
        if args is None:
            continue
        result = results[run]
        print(f'::group::{describe(run)} (exit {result.returncode})')
        print(result.stdout, end='')
        print('::endgroup::')
        if result.returncode != 0:
            failed.append(describe(run))
    for run in failed:
        print(f'::error::go test failed: {run}')
    return 1 if failed else 0


_LISTED = re.compile(r'^(Test|Fuzz|Example)\w*$')


def listed_tests(package, build, race):
    """The top-level tests, fuzz targets and examples of a package in a build."""
    args = ['test', '-list', '.', '-vet=off']
    if race:
        args += RACE
    if TAGS[build]:
        args += ['-tags', TAGS[build]]
    out = go(*args, package, capture=True).stdout
    return {line for line in out.splitlines() if _LISTED.match(line)}


_TEST_FUNC = re.compile(r'^func ((?:Test|Fuzz|Example)\w*)\(', re.MULTILINE)


def added_tests(base, extra):
    """The top-level tests per package in the test files that go list selects
    with the arguments extra but not with base (nothing is compiled)."""
    def files(args):
        out = go('list', *args, '-f',
                 '{{.ImportPath}}\t{{.Dir}}\t{{join .TestGoFiles ","}},{{join .XTestGoFiles ","}}',
                 *PATTERNS['plain'], capture=True).stdout
        found = {}
        for line in out.splitlines():
            package, directory, names = line.split('\t')
            found[package] = (directory, {n for n in names.split(',') if n})
        return found
    before, after = files(base), files(extra)
    result = {}
    for package, (directory, names) in after.items():
        tests = set()
        for name in names - before.get(package, ('', set()))[1]:
            tests |= set(_TEST_FUNC.findall((Path(directory) / name).read_text(encoding='utf-8')))
        if tests:
            result[package] = tests
    return result


def no_race_tests():
    """The tests that only a build without the race detector contains."""
    return added_tests(['-race'], [])


def e2e_tests(race=True):
    """The tests that only the e2e build contains. That build is the backend
    of the browser suite and is never released, so the other tests run in the
    plain build only."""
    flags = ['-race'] if race else []
    return added_tests(flags, [*flags, '-tags', TAGS['e2e']])


def coverage_problems(shards, groups, package_sets, tests, unsplit_no_race=None):
    """Every way the shards miss or repeat part of the suite.

    package_sets maps a build to its packages; tests maps (package, build,
    race) to the listed tests of a split package; unsplit_no_race maps a
    build to the tests per package that only its build without the race
    detector contains.
    """
    problems = []
    for build, by_package in sorted((unsplit_no_race or {}).items()):
        for package, names in sorted(by_package.items()):
            if package in groups:
                continue
            for test in sorted(names):
                problems.append(f'{package} ({build}) builds {test} only without the race detector, and the '
                                'package runs only with it; split the package and list the test in a group '
                                'that runs without it')
    runs = {}
    for name, shard_runs in shards.items():
        for run in shard_runs:
            if run.build not in package_sets:
                problems.append(f'{name}: unknown build {run.build}')
                continue
            if run.package is not None and run.group not in groups.get(run.package, {}):
                problems.append(f'{name}: {run.package} has no group {run.group}')
                continue
            runs.setdefault(run, []).append(name)
    for run, names in runs.items():
        if len(names) > 1:
            problems.append(f'{describe(run)} runs in {len(names)} shards: {", ".join(names)}')
    for build, build_packages in package_sets.items():
        if Run(build) not in runs:
            problems.append(f'no shard runs the unsplit packages of the {build} build')
        for package in groups:
            if package not in build_packages:
                continue
            for group in groups[package]:
                of_group = [run for run in runs if (run.build, run.package, run.group) == (build, package, group)]
                if not of_group:
                    problems.append(f'no shard runs {describe(Run(build, package, group))}')
                    continue
                parts = of_group[0].parts
                if sorted((run.part, run.parts) for run in of_group) != [(n + 1, parts) for n in range(parts)]:
                    problems.append(f'the parts of {describe(Run(build, package, group))} are incomplete')
                if parts > 1 and group is not None:
                    problems.append(f'{describe(Run(build, package, group))} is split; only the remaining tests can be')
    for package, package_groups in groups.items():
        if not any(package in p for p in package_sets.values()):
            problems.append(f'{package} is split but not in any build')
        if None not in package_groups or package_groups[None] is not None:
            problems.append(f'{package} has no group for the remaining tests')
        seen = {}
        for group, names in package_groups.items():
            for test in names or ():
                if test in seen:
                    problems.append(f'{package} lists {test} in {seen[test]} and {group}')
                seen[test] = group
        no_race = {t for g, names in package_groups.items() if g in NO_RACE for t in names or ()}
        for build, build_packages in package_sets.items():
            if package not in build_packages:
                continue
            race_only_missing = tests[package, build, False] - tests[package, build, True] - no_race
            for test in sorted(race_only_missing):
                problems.append(f'{package} ({build}) builds {test} only without the race detector; '
                                'list it in a group that runs without it')
            for group, names in package_groups.items():
                available = tests[package, build, group not in NO_RACE]
                for test in names or ():
                    if test not in available:
                        problems.append(f'{package} ({build}) has no test {test} for group {group}')
    return problems


def assignment(groups, package_sets, tests, shards):
    """Lines "<build> <package> <test> <shard>" for every test of a split package."""
    where = {run: name for name, shard_runs in shards.items() for run in shard_runs}
    lines = []
    for package, package_groups in groups.items():
        for build, build_packages in package_sets.items():
            if package not in build_packages:
                continue
            listed = {t: g for g, names in package_groups.items() for t in names or ()}
            race_tests = tests[package, build, True]
            parts = {test: run for run in where if run.parts > 1 and (run.build, run.package) == (build, package)
                     for test in part_of(run, race_tests)}
            for test in sorted(race_tests | set(listed)):
                shard = where.get(parts.get(test, Run(build, package, listed.get(test))), 'NONE')
                lines.append(f'{build} {package} {test} {shard}')
            for test in sorted(tests[package, build, False] - race_tests - set(listed)):
                lines.append(f'{build} {package} {test} NONE')
    return lines


def check():
    package_sets = {'plain': set(packages('plain')), 'e2e': set()}
    tests = {(package, 'plain', race): listed_tests(package, 'plain', race)
             for package in GROUPS for race in (True, False)}
    for line in assignment(GROUPS, package_sets, tests, SHARDS):
        print(line)
    problems = coverage_problems(SHARDS, GROUPS, package_sets, tests, {'plain': no_race_tests()})
    own = e2e_tests()
    if own != e2e_tests(race=False):
        problems.append('the e2e build has tests that are built only without the race detector; it runs with it')
    for problem in problems:
        print(f'::error::{problem}')
    if problems:
        return 1
    print(f'Every test runs in exactly one shard; unsplit packages: {len(package_sets["plain"] - set(GROUPS))}, '
          f'tests of the e2e build: {sum(map(len, own.values()))}')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='action', required=True)
    run = sub.add_parser('run')
    run.add_argument('shard', choices=sorted(SHARDS))
    sub.add_parser('check')
    args = parser.parse_args(argv)
    if args.action == 'run':
        return run_shard(args.shard)
    return check()


if __name__ == '__main__':
    sys.exit(main())
