"""Behavior tests for the privileged Dependabot vendor gate."""

import json
from pathlib import Path
import subprocess
import sys
from tests.support import ToolTestCase



ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'dependabot_vendor.py'
HEAD_SHA = 'a' * 40


def _payloads():
    event = {
        'action': 'completed',
        'repository': {
            'full_name': 'bifrost0x/webssh',
            'default_branch': 'main',
        },
        'workflow_run': {
            'id': 123456,
            'name': 'Tests',
            'event': 'pull_request',
            'conclusion': 'failure',
            'head_branch': 'dependabot/npm_and_yarn/npm-minor-and-patch-123',
            'head_sha': HEAD_SHA,
            'head_repository': {'full_name': 'bifrost0x/webssh'},
            'actor': {'login': 'dependabot[bot]'},
            'pull_requests': [{'number': 81}],
        },
    }
    pull_request = {
        'number': 81,
        'state': 'open',
        'user': {'login': 'dependabot[bot]'},
        'head': {
            'ref': 'dependabot/npm_and_yarn/npm-minor-and-patch-123',
            'sha': HEAD_SHA,
            'repo': {'full_name': 'bifrost0x/webssh'},
        },
        'base': {'ref': 'main'},
        'changed_files': 2,
    }
    files = [
        {'filename': 'package.json', 'status': 'modified'},
        {'filename': 'package-lock.json', 'status': 'modified'},
    ]
    jobs = {
        'jobs': [
            {
                'name': 'browser-e2e',
                'conclusion': 'failure',
                'steps': [
                    {
                        'name': 'Check vendored frontend assets',
                        'conclusion': 'failure',
                    }
                ],
            }
        ]
    }
    return event, pull_request, files, jobs


def _run_validator(tmp_path, mutate=None, ecosystem=None):
    event, pull_request, files, jobs = _payloads()
    if mutate is not None:
        mutate(event, pull_request, files, jobs)

    inputs = {}
    for name, payload in (
        ('event', event),
        ('pull-request', pull_request),
        ('files', files),
        ('jobs', jobs),
    ):
        path = tmp_path / f'{name}.json'
        path.write_text(json.dumps(payload), encoding='utf-8')
        inputs[name] = path

    output = tmp_path / 'github-output.txt'
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            'validate',
            *(['--ecosystem', ecosystem] if ecosystem else []),
            '--event',
            str(inputs['event']),
            '--pull-request',
            str(inputs['pull-request']),
            '--files',
            str(inputs['files']),
            '--jobs',
            str(inputs['jobs']),
            '--github-output',
            str(output),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, output


class DependabotVendorTest(ToolTestCase):
    def test_valid_dependabot_npm_run_emits_sanitized_push_coordinates(self):
        tmp_path = self.tmp_path()
        result, output = _run_validator(tmp_path)

        assert result.returncode == 0, result.stderr
        assert output.read_text(encoding='utf-8').splitlines() == [
            'head_ref=dependabot/npm_and_yarn/npm-minor-and-patch-123',
            f'head_sha={HEAD_SHA}',
            'pr_number=81',
        ]

    def test_valid_sharded_browser_job_is_accepted(self):
        tmp_path = self.tmp_path()
        def mutate(_event, _pull_request, _files, jobs):
            jobs['jobs'][0]['name'] = 'browser-e2e (1/2)'

        result, output = _run_validator(tmp_path, mutate)

        assert result.returncode == 0, result.stderr
        assert output.exists()

    def test_vendor_check_failure_in_lint_job_is_accepted(self):
        tmp_path = self.tmp_path()
        def mutate(_event, _pull_request, _files, jobs):
            jobs['jobs'][0]['name'] = 'lint'

        result, output = _run_validator(tmp_path, mutate)

        assert result.returncode == 0, result.stderr
        assert output.exists()

    def test_vendor_check_failure_in_other_jobs_is_rejected(self):
        for name in ['lint-extra', 'pre-lint', 'pytest']:
            with self.subTest(name=name):
                tmp_path = self.tmp_path()
                def mutate(_event, _pull_request, _files, jobs):
                    jobs['jobs'][0]['name'] = name

                result, output = _run_validator(tmp_path, mutate)

                assert result.returncode != 0
                assert not output.exists()

    def test_tests_workflow_runs_the_vendor_check_in_the_lint_job(self):
        from scripts.dependabot_vendor import PROFILES
        workflow = (ROOT / '.github/workflows/tests.yml').read_text(encoding='utf-8')
        lint_job = workflow.split('\n  lint:', 1)[1].split('\n  browser-e2e-shards:', 1)[0]

        assert PROFILES['npm'].failed_job.fullmatch('lint')
        assert f"- name: {PROFILES['npm'].failed_step}\n        run: npm run vendor:check" in lint_job

    def test_gate_rejects_pr_code_outside_manifests_and_generated_vendor(self):
        tmp_path = self.tmp_path()
        def add_untrusted_script(_event, pull_request, files, _jobs):
            files.append({'filename': 'scripts/vendor.js', 'status': 'modified'})
            pull_request['changed_files'] = len(files)

        result, output = _run_validator(tmp_path, add_untrusted_script)

        assert result.returncode == 1
        assert 'scripts/vendor.js' in result.stderr
        assert not output.exists()

    def test_gate_rejects_mismatched_workflow_and_live_pr_heads(self):
        tmp_path = self.tmp_path()
        def change_pr_head(_event, pull_request, _files, _jobs):
            pull_request['head']['sha'] = 'b' * 40

        result, output = _run_validator(tmp_path, change_pr_head)

        assert result.returncode == 1
        assert 'head SHA' in result.stderr
        assert not output.exists()

    def test_gate_rejects_non_dependabot_or_cross_context_runs(self):
        for mutate, message in [
                (
                    lambda event, _pr, _files, _jobs: event['workflow_run']['actor'].update(
                        login='octocat'
                    ),
                    'actor',
                ),
                (
                    lambda _event, pr, _files, _jobs: pr['user'].update(login='octocat'),
                    'author',
                ),
                (
                    lambda event, _pr, _files, _jobs: event['workflow_run'].update(
                        head_branch='feature/not-dependabot'
                    ),
                    'branch',
                ),
                (
                    lambda _event, pr, _files, _jobs: pr['base'].update(ref='release'),
                    'default branch',
                ),
            ]:
            with self.subTest(mutate=mutate, message=message):
                tmp_path = self.tmp_path()
                result, output = _run_validator(tmp_path, mutate)

                assert result.returncode == 1
                assert message in result.stderr.lower()
                assert not output.exists()

    def test_gate_rejects_runs_without_a_failed_vendor_check(self):
        for conclusion in ['success', 'cancelled', 'skipped']:
            with self.subTest(conclusion=conclusion):
                tmp_path = self.tmp_path()
                def change_conclusion(event, _pull_request, _files, jobs):
                    event['workflow_run']['conclusion'] = conclusion
                    jobs['jobs'][0]['steps'][0]['conclusion'] = conclusion

                result, output = _run_validator(tmp_path, change_conclusion)

                assert result.returncode == 1
                assert 'vendor' in result.stderr.lower() or 'conclusion' in result.stderr.lower()
                assert not output.exists()

    def test_stage_captures_added_modified_and_removed_vendor_files_only(self):
        tmp_path = self.tmp_path()
        repository = tmp_path / 'repository'
        vendor = repository / 'static' / 'vendor'
        vendor.mkdir(parents=True)
        (vendor / 'modified.js').write_text('old', encoding='utf-8')
        (vendor / 'removed.js').write_text('remove', encoding='utf-8')
        subprocess.run(['git', 'init'], cwd=repository, check=True, capture_output=True)
        subprocess.run(
            ['git', 'add', 'static/vendor'],
            cwd=repository,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                'git',
                '-c',
                'user.name=Test',
                '-c',
                'user.email=test@example.invalid',
                'commit',
                '-m',
                'fixture',
            ],
            cwd=repository,
            check=True,
            capture_output=True,
        )

        (vendor / 'modified.js').write_text('new', encoding='utf-8')
        (vendor / 'removed.js').unlink()
        (vendor / 'added.js').write_text('added', encoding='utf-8')
        (repository / 'outside.txt').write_text('never stage', encoding='utf-8')
        output = tmp_path / 'stage-output.txt'

        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                'stage',
                '--root',
                str(repository),
                '--github-output',
                str(output),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        assert result.returncode == 0, result.stderr
        assert output.read_text(encoding='utf-8').splitlines() == ['changed=true']
        staged = subprocess.run(
            ['git', 'diff', '--cached', '--name-only'],
            cwd=repository,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        assert staged == [
            'static/vendor/added.js',
            'static/vendor/modified.js',
            'static/vendor/removed.js',
        ]
        assert 'outside.txt' not in staged

    def test_npm_gate_rejects_pip_branches(self):
        tmp_path = self.tmp_path()
        def pip_branch(event, pull_request, _files, _jobs):
            event['workflow_run']['head_branch'] = 'dependabot/pip/python-minor-and-patch-34c4db8fb1'
            pull_request['head']['ref'] = event['workflow_run']['head_branch']

        result, output = _run_validator(tmp_path, pip_branch)

        assert result.returncode == 1
        assert 'branch' in result.stderr
        assert not output.exists()
