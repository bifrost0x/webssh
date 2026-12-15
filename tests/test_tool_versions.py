"""The weekly check reports pinned CI tools that fell behind their upstream release."""

import json
from pathlib import Path
from types import SimpleNamespace

from scripts.check_tool_versions import TOOLS, WORKFLOW, outdated, pinned_versions
from tests.support import ToolTestCase


def releases(tags):
    def runner(arguments, **options):
        assert arguments[:4] == ['gh', 'api', '--method', 'GET']
        assert options['check'] and options['timeout']
        tool = arguments[4].removeprefix('/repos/').removesuffix('/releases/latest')
        return SimpleNamespace(stdout=json.dumps({'tag_name': tags[tool]}))
    return runner


class ToolVersionsTest(ToolTestCase):
    def test_the_tests_workflow_pins_one_release_of_every_tool(self):
        pinned = pinned_versions(Path(WORKFLOW).read_text(encoding='utf-8'))
        assert set(pinned) == set(TOOLS)
        assert all(len(version) == 3 for version in pinned.values())

    def test_a_missing_or_second_pin_is_rejected(self):
        url = 'https://github.com/{}/releases/download/{}/tool.tar.gz\n'
        complete = ''.join(url.format(tool, 'v1.2.3') for tool in TOOLS)
        assert pinned_versions(complete)[TOOLS[0]] == (1, 2, 3)
        for text in ('', complete + url.format(TOOLS[0], 'v1.2.4'), complete.replace('v1.2.3', 'main')):
            with self.subTest(text=text), self.assertRaises(ValueError):
                pinned_versions(text)

    def test_only_a_newer_release_is_reported(self):
        pinned = {'gitleaks/gitleaks': (8, 30, 1), 'zizmorcore/zizmor': (1, 33, 1), 'astral-sh/ruff': (0, 17, 7)}
        current = {'gitleaks/gitleaks': 'v8.30.1', 'zizmorcore/zizmor': 'v1.33.1', 'astral-sh/ruff': '0.17.7'}
        assert outdated(pinned, runner=releases(current)) == []
        # Compared by number, so 0.17.10 is newer than 0.17.7.
        findings = outdated(pinned, runner=releases({**current, 'astral-sh/ruff': '0.17.10'}))
        assert findings == ['astral-sh/ruff is pinned to 0.17.7; 0.17.10 is available']
        assert outdated(pinned, runner=releases({**current, 'zizmorcore/zizmor': 'v1.33.0'})) == []

    def test_an_unreadable_release_fails_the_check(self):
        pinned = {'astral-sh/ruff': (0, 17, 7)}
        for tag in ('nightly', None):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                outdated(pinned, runner=releases({'astral-sh/ruff': tag}))
