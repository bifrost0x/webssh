"""The weekly check reports pinned CI tools that fell behind their upstream release."""

import json
from pathlib import Path
from types import SimpleNamespace

from scripts.check_tool_versions import PINS, outdated, pinned_versions
from tests.support import ToolTestCase

ROOT = Path(__file__).resolve().parents[1]


def releases(tags):
    def runner(arguments, **options):
        assert arguments[:4] == ['gh', 'api', '--method', 'GET']
        assert options['check'] and options['timeout']
        tool, _, kind = arguments[4].removeprefix('/repos/').partition('/releases/latest')
        if tool.endswith('/tags?per_page=100'):
            names = tags[tool.removesuffix('/tags?per_page=100')]
            return SimpleNamespace(stdout=json.dumps([{'name': name} for name in names]))
        return SimpleNamespace(stdout=json.dumps({'tag_name': tags[tool]}))
    return runner


class ToolVersionsTest(ToolTestCase):
    def copy_of_the_pinned_files(self):
        root = self.tmp_path()
        for places in PINS.values():
            for path, _pattern in places:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text((ROOT / path).read_text(encoding='utf-8'), encoding='utf-8')
        return root

    def test_the_repository_pins_one_release_of_every_tool(self):
        pinned = pinned_versions(ROOT)
        assert set(pinned) == set(PINS)
        assert all(len(version) == 3 for version in pinned.values())

    def test_a_missing_pin_is_rejected(self):
        root = self.copy_of_the_pinned_files()
        (root / 'tests/image/check.sh').write_text('TRIVY_IMG=\n', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'does not pin aquasecurity/trivy'):
            pinned_versions(root)

    def test_pins_of_one_tool_that_disagree_are_rejected(self):
        root = self.copy_of_the_pinned_files()
        script = root / 'tests/image/check.sh'
        text = script.read_text(encoding='utf-8')
        script.write_text(text.replace('TRIVY_IMG=aquasec/trivy:', 'TRIVY_IMG=aquasec/trivy:9', 1), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'aquasecurity/trivy is pinned to different versions'):
            pinned_versions(root)

    def test_a_pin_that_is_no_version_is_rejected(self):
        root = self.copy_of_the_pinned_files()
        workflow = root / '.github/workflows/go.yml'
        text = workflow.read_text(encoding='utf-8')
        workflow.write_text(text.replace('GOSEC_VERSION: v', 'GOSEC_VERSION: latest-v', 1), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'Unexpected version'):
            pinned_versions(root)

    def test_a_project_without_releases_is_compared_with_its_highest_tag(self):
        pinned = {'golang/vuln': (1, 11, 0)}
        assert outdated(pinned, runner=releases({'golang/vuln': ['v1.9.0', 'v1.11.0', 'cmd/x/v9.0.0']})) == []
        assert outdated(pinned, runner=releases({'golang/vuln': ['v1.11.0', 'v1.12.0']})) == [
            'golang/vuln is pinned to 1.11.0; 1.12.0 is available',
        ]
        with self.assertRaises(ValueError):
            outdated(pinned, runner=releases({'golang/vuln': ['nightly']}))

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
