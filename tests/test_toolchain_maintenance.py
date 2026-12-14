"""Regression coverage for reproducible tool selection and lock preservation."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_every_uv_setup_consumes_the_same_required_version():
    config = tomllib.loads((ROOT / 'uv.toml').read_text(encoding='utf-8'))
    assert re.fullmatch(r'==\d+\.\d+\.\d+', config['required-version'])
    setups = []
    for path in (ROOT / '.github/workflows').glob('*.yml'):
        for block in re.split(r'\n\s+- (?:name:|uses:)', path.read_text(encoding='utf-8')):
            if 'astral-sh/setup-uv@' in block:
                assert 'version-file: uv.toml' in block, path
                assert not re.search(r'^\s+version:', block, re.M), path
                setups.append(path)
    assert len(setups) == 2


@pytest.mark.parametrize('mode', ['late-failure', 'check', 'conflicting-options'])
def test_lock_generator_preserves_existing_files_without_a_successful_update(tmp_path, mode):
    """A late resolver failure or read-only invocation cannot replace any lock."""
    pwsh = shutil.which('pwsh')
    if not pwsh:
        pytest.skip('PowerShell is required to exercise the real lock generator')
    scripts = tmp_path / 'scripts'
    scripts.mkdir()
    shutil.copyfile(ROOT / 'scripts/lock_requirements.ps1', scripts / 'lock_requirements.ps1')
    names = ('requirements-test',)
    for name in names:
        (tmp_path / (name + '.in')).write_text('example==1\n', encoding='utf-8')
        (tmp_path / (name + '.txt')).write_bytes(b'--require-hashes\nexample==1\n')
    original = {name: (tmp_path / (name + '.txt')).read_bytes() for name in names}
    runner = tmp_path / 'run.ps1'
    runner.write_text('''$global:lockTestCalls = 0
function global:uv {
    $global:lockTestCalls += 1
    if ($env:LOCK_TEST_MODE -eq 'conflicting-options') { throw 'resolver must not run' }
    if ($env:LOCK_TEST_MODE -eq 'late-failure' -and $global:lockTestCalls -eq 1) {
        $global:LASTEXITCODE = 1
        return
    }
    $outputIndex = [array]::IndexOf($args, '--output-file') + 1
    [System.IO.File]::WriteAllText($args[$outputIndex], "example==1`n")
    $global:LASTEXITCODE = 0
}
try {
    if ($env:LOCK_TEST_MODE -eq 'check') { & ./scripts/lock_requirements.ps1 -Check }
    elseif ($env:LOCK_TEST_MODE -eq 'conflicting-options') { & ./scripts/lock_requirements.ps1 -Check -Upgrade }
    else { & ./scripts/lock_requirements.ps1 -Upgrade }
    exit 0
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
''', encoding='utf-8')
    result = subprocess.run([pwsh, '-NoProfile', '-File', str(runner)], cwd=tmp_path,
                            env={**os.environ, 'LOCK_TEST_MODE': mode}, capture_output=True,
                            text=True, encoding='utf-8', timeout=30)
    assert result.returncode == (0 if mode == 'check' else 1), result.stderr
    if mode == 'late-failure':
        assert 'could not compile requirements-test.in' in result.stderr
    if mode == 'conflicting-options':
        assert '-Check and -Upgrade cannot be used together' in result.stderr
        assert 'resolver must not run' not in result.stderr
    assert {name: (tmp_path / (name + '.txt')).read_bytes() for name in names} == original


def test_lock_generator_never_seeds_the_resolver_with_committed_hashes(tmp_path):
    """uv keeps seeded hash lines unverified, so -Check could not detect added hashes."""
    pwsh = shutil.which('pwsh')
    if not pwsh:
        pytest.skip('PowerShell is required to exercise the real lock generator')
    scripts = tmp_path / 'scripts'
    scripts.mkdir()
    shutil.copyfile(ROOT / 'scripts/lock_requirements.ps1', scripts / 'lock_requirements.ps1')
    names = ('requirements-test',)
    bogus = '--hash=sha256:' + 'ab' * 32
    for name in names:
        (tmp_path / (name + '.in')).write_text('example==1\n', encoding='utf-8')
        (tmp_path / (name + '.txt')).write_text(
            '--require-hashes\n'
            "example==1 ; sys_platform == 'win32' \\\n"
            f'    {bogus} \\\n'
            f'    {bogus}\n'
            '    # via -r requirements-test.in\n',
            encoding='utf-8',
        )
    seeds = tmp_path / 'seeds'
    seeds.mkdir()
    runner = tmp_path / 'run.ps1'
    runner.write_text('''function global:uv {
    $outputIndex = [array]::IndexOf($args, '--output-file') + 1
    $output = $args[$outputIndex]
    Copy-Item -LiteralPath $output -Destination (Join-Path $env:LOCK_TEST_SEEDS (Split-Path $output -Leaf))
    [System.IO.File]::WriteAllText($output, "example==1`n")
    $global:LASTEXITCODE = 0
}
try { & ./scripts/lock_requirements.ps1 -Check; exit 0 }
catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
''', encoding='utf-8')
    result = subprocess.run([pwsh, '-NoProfile', '-File', str(runner)], cwd=tmp_path,
                            env={**os.environ, 'LOCK_TEST_SEEDS': str(seeds)},
                            capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert result.returncode == 1
    assert 'requirements-test.txt is out of date' in result.stderr
    seed = (seeds / 'requirements-test.txt').read_text(encoding='utf-8')
    assert seed.splitlines() == [
        '--require-hashes',
        "example==1 ; sys_platform == 'win32'",
        '    # via -r requirements-test.in',
    ]
