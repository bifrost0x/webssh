"""Report pinned CI tools that have a newer upstream release.

The secret scanner, the workflow auditor and the Python linter are installed
as checksum-pinned release binaries, which no update service tracks. This
check reads the pinned versions from the Tests workflow and compares them
with the latest release of each project. It only reads.
"""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
import re
import subprocess
from typing import Any


WORKFLOW = Path('.github/workflows/tests.yml')
TOOLS = ('gitleaks/gitleaks', 'zizmorcore/zizmor', 'astral-sh/ruff')
VERSION = re.compile(r'v?(\d+)\.(\d+)\.(\d+)')

Runner = Callable[..., Any]


def _parse(version: str) -> tuple[int, ...]:
    match = VERSION.fullmatch(version)
    if match is None:
        raise ValueError(f'Unexpected version {version!r}')
    return tuple(int(part) for part in match.groups())


def pinned_versions(workflow: str) -> dict[str, tuple[int, ...]]:
    """The one release of each tool that the workflow downloads."""
    pinned = {}
    for tool in TOOLS:
        found = set(re.findall(
            rf'https://github\.com/{re.escape(tool)}/releases/download/([^/\s]+)/', workflow,
        ))
        if len(found) != 1:
            raise ValueError(f'Expected exactly one pinned release of {tool}, found {sorted(found)}')
        pinned[tool] = _parse(found.pop())
    return pinned


def latest_version(tool: str, *, runner: Runner = subprocess.run) -> tuple[int, ...]:
    result = runner(
        ['gh', 'api', '--method', 'GET', f'/repos/{tool}/releases/latest'],
        check=True, capture_output=True, text=True, timeout=60,
    )
    tag = json.loads(result.stdout).get('tag_name')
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
    findings = outdated(pinned_versions(WORKFLOW.read_text(encoding='utf-8')))
    for finding in findings:
        print(finding)
    if findings:
        raise SystemExit(
            'Update the release, its checksum and the fallback image digest in '
            f'{WORKFLOW.as_posix()}.'
        )
    print('Every pinned tool is at its latest release.')


if __name__ == '__main__':
    main()
