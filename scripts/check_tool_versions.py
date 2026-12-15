"""Report pinned CI tools that have a newer upstream release.

The scanners and linters of the workflows are pinned by version, checksum or
digest in places that no update service tracks. This check reads every such
pin and compares it with the latest release of its project. It only reads.
"""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
import re
import subprocess
from typing import Any


TESTS = '.github/workflows/tests.yml'
GO = '.github/workflows/go.yml'
SECURITY = '.github/workflows/security.yml'
PUBLISH = '.github/workflows/docker-publish.yml'
TRIVY_ENGINE = r'aquasecurity/trivy-action@[^\n]*\n\s+with:\n\s+version: (\S+)'
# Project -> the places that pin it; all of them must name the same release.
PINS = {
    'gitleaks/gitleaks': [(TESTS, r'gitleaks/gitleaks/releases/download/([^/\s]+)/')],
    'zizmorcore/zizmor': [(TESTS, r'zizmorcore/zizmor/releases/download/([^/\s]+)/')],
    'astral-sh/ruff': [(TESTS, r'astral-sh/ruff/releases/download/([^/\s]+)/')],
    'rhysd/actionlint': [(TESTS, r'ACTIONLINT_VERSION: (\S+)')],
    'dominikh/go-tools': [(GO, r'STATICCHECK_VERSION: (\S+)')],
    'securego/gosec': [(GO, r'GOSEC_VERSION: (\S+)')],
    'golang/vuln': [
        (GO, r'GOVULNCHECK_VERSION: (\S+)'),
        ('.github/workflows/release-vulncheck.yml', r'GOVULNCHECK_VERSION: (\S+)'),
    ],
    'anchore/syft': [(SECURITY, r'syft-version: (\S+)')],
    'aquasecurity/trivy': [
        (SECURITY, TRIVY_ENGINE),
        (PUBLISH, TRIVY_ENGINE),
        ('tests/image/check.sh', r'TRIVY_IMG=aquasec/trivy:([^@\s]+)@'),
    ],
}
# Projects that tag their versions without publishing a release.
TAGGED_ONLY = frozenset({'golang/vuln'})
VERSION = re.compile(r'v?(\d+)\.(\d+)\.(\d+)')

Runner = Callable[..., Any]


def _parse(version: str) -> tuple[int, ...]:
    match = VERSION.fullmatch(version)
    if match is None:
        raise ValueError(f'Unexpected version {version!r}')
    return tuple(int(part) for part in match.groups())


def pinned_versions(root: Path) -> dict[str, tuple[int, ...]]:
    """The one release of each tool that the repository pins."""
    pinned = {}
    for tool, places in PINS.items():
        found = set()
        for path, pattern in places:
            matches = re.findall(pattern, (root / path).read_text(encoding='utf-8'))
            if not matches:
                raise ValueError(f'{path} does not pin {tool}')
            found.update(_parse(match) for match in matches)
        if len(found) != 1:
            raise ValueError(f'{tool} is pinned to different versions: {sorted(found)}')
        pinned[tool] = found.pop()
    return pinned


def _api(path: str, runner: Runner) -> Any:
    result = runner(
        ['gh', 'api', '--method', 'GET', path],
        check=True, capture_output=True, text=True, timeout=60,
    )
    return json.loads(result.stdout)


def latest_version(tool: str, *, runner: Runner = subprocess.run) -> tuple[int, ...]:
    if tool in TAGGED_ONLY:
        names = [tag.get('name', '') for tag in _api(f'/repos/{tool}/tags?per_page=100', runner)]
        versions = [_parse(name) for name in names if VERSION.fullmatch(name)]
        if not versions:
            raise ValueError(f'{tool} has no version tag')
        return max(versions)
    tag = _api(f'/repos/{tool}/releases/latest', runner).get('tag_name')
    if not isinstance(tag, str):
        raise ValueError(f'Latest release of {tool} has no tag')
    return _parse(tag)


def outdated(pinned: dict[str, tuple[int, ...]], *, runner: Runner = subprocess.run) -> list[str]:
    findings = []
    for tool, version in pinned.items():
        latest = latest_version(tool, runner=runner)
        if latest > version:
            findings.append(
                f'{tool} is pinned to {".".join(map(str, version))}; '
                f'{".".join(map(str, latest))} is available'
            )
    return findings


def main() -> None:
    findings = outdated(pinned_versions(Path('.')))
    for finding in findings:
        print(finding)
    if findings:
        raise SystemExit('Update every pin of the tool together with its checksum or image digest.')
    print('Every pinned tool is at its latest release.')


if __name__ == '__main__':
    main()
