"""Orphan pruning must never touch tagged versions or manifests they reference."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch


from scripts.prune_image_orphans import DEFAULT_MIN_AGE_DAYS, apply, child_digests, list_versions, main, plan
from tests.support import ToolTestCase


IMAGE = 'ghcr.io/bifrost0x/webssh'
NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
OLD = (NOW - timedelta(days=120)).isoformat().replace('+00:00', 'Z')
YOUNG = (NOW - timedelta(days=1)).isoformat().replace('+00:00', 'Z')
MIN_AGE = timedelta(days=DEFAULT_MIN_AGE_DAYS)
INDEX = 'application/vnd.oci.image.index.v1+json'
MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
UNKNOWN = {'os': 'unknown', 'architecture': 'unknown'}


def digest(char):
    return 'sha256:' + char * 64


def version(version_id, char, tags, created=OLD):
    return {
        'id': version_id, 'name': digest(char), 'created_at': created,
        'metadata': {'package_type': 'container', 'container': {'tags': tags}},
    }


class Registry:
    def __init__(self, versions, indexes, platforms=None):
        self.versions = versions
        self.indexes = indexes
        self.platforms = platforms or {}
        self.calls = []

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        assert kwargs['check'] is True
        assert kwargs.get('shell', False) is False
        if args[:2] == ['gh', 'api']:
            method, path = args[3], args[4]
            if method == 'DELETE':
                return SimpleNamespace(stdout='')
            assert method == 'GET'
            page = int(path.rsplit('page=', 1)[1])
            return SimpleNamespace(stdout=json.dumps(self.versions[(page - 1) * 100:page * 100]))
        assert args[:5] == ['docker', 'buildx', 'imagetools', 'inspect', '--raw']
        reference = args[5]
        assert reference.startswith(IMAGE + '@')
        children = self.indexes.get(reference.split('@', 1)[1])
        if children is None:
            return SimpleNamespace(stdout=json.dumps({'schemaVersion': 2, 'mediaType': MANIFEST}))
        return SimpleNamespace(stdout=json.dumps({
            'schemaVersion': 2, 'mediaType': INDEX,
            'manifests': [
                {'digest': child, 'platform': self.platforms.get(child, UNKNOWN)} for child in children
            ],
        }))


def refusing(version_id, **output):
    """A runner that fails for one version only."""
    def run(arguments, **options):
        if arguments[-1].endswith(f'/{version_id}'):
            raise subprocess.CalledProcessError(1, arguments, **output)
        return SimpleNamespace(stdout='')
    return run


def _plan(registry):
    versions = list_versions('bifrost0x', 'webssh', runner=registry)
    return plan(versions, IMAGE, NOW, MIN_AGE, runner=registry)


def _deleted_ids(result):
    return [item['id'] for item in result['deletions']]


class PruneImageOrphansTest(ToolTestCase):
    def test_promoted_candidate_and_release_children_survive(self):
        registry = Registry(
            [
                version(1, 'a', ['latest', 'main', 'candidate-10-1']),
                version(2, 'b', []),  # amd64 child of the release
                version(3, 'c', []),  # attestation of the release
                version(4, 'd', ['3.1.0', '3.1', 'candidate-9-1']),
                version(5, 'e', []),
            ],
            {digest('a'): [digest('b'), digest('c')], digest('d'): [digest('e')]},
        )
        assert _deleted_ids(_plan(registry)) == []

    def test_only_unreferenced_untagged_versions_are_removed(self):
        registry = Registry(
            [
                version(1, 'a', ['latest', 'candidate-10-1']),
                version(2, 'b', []),
                version(3, 'f', ['candidate-8-1']),  # superseded candidate stays
                version(4, '7', []),                 # child of that candidate
                version(5, '8', []),                 # orphan of a failed run
                version(6, '9', []),                 # older orphan
            ],
            {digest('a'): [digest('b')], digest('f'): [digest('7'), digest('b')]},
        )
        registry.versions[5]['created_at'] = (NOW - timedelta(days=150)).isoformat().replace('+00:00', 'Z')
        result = _plan(registry)
        assert _deleted_ids(result) == [6, 5]
        assert result['kept_tagged'] == 2

    def test_a_former_image_whose_tag_moved_on_stays_pullable_by_digest(self):
        platforms = {
            digest('b'): {'os': 'linux', 'architecture': 'amd64'},
            digest('c'): {'os': 'linux', 'architecture': 'arm64'},
            digest('3'): {'os': 'linux', 'architecture': 'amd64'},
        }
        registry = Registry(
            [
                version(1, 'a', []),   # an earlier main: both platforms and their attestations
                version(2, 'b', []),
                version(3, 'c', []),
                version(4, 'd', []),
                version(5, 'e', []),
                version(6, '2', []),   # native build of a failed run: one platform, never assembled
                version(7, '3', []),
                version(8, '4', []),
                version(9, '5', []),   # single manifest nothing references
            ],
            {
                digest('a'): [digest('b'), digest('c'), digest('d'), digest('e')],
                digest('2'): [digest('3'), digest('4')],
            },
            platforms,
        )
        result = _plan(registry)
        assert sorted(_deleted_ids(result)) == [6, 7, 8, 9]
        assert result['kept_former_images'] == 1

    def test_young_candidates_and_in_flight_native_builds_are_kept(self):
        registry = Registry(
            [
                version(1, 'a', ['latest']),
                version(2, 'f', ['candidate-11-2'], created=YOUNG),
                version(3, '7', [], created=YOUNG),
                version(4, '8', []),
            ],
            {digest('f'): [digest('8')]},
        )
        assert _deleted_ids(_plan(registry)) == []

    def test_orphans_younger_than_the_default_retention_are_kept(self):
        assert DEFAULT_MIN_AGE_DAYS == 90
        just_inside = (NOW - timedelta(days=89)).isoformat().replace('+00:00', 'Z')
        just_outside = (NOW - timedelta(days=90)).isoformat().replace('+00:00', 'Z')
        registry = Registry(
            [
                version(1, 'a', ['latest']),
                version(2, '7', [], created=just_inside),
                version(3, '8', [], created=just_outside),
            ],
            {},
        )
        assert _deleted_ids(_plan(registry)) == [3]

    def test_tagged_versions_are_never_deleted_whatever_their_tags(self):
        registry = Registry(
            [
                version(1, 'a', ['candidate-1-1']),
                version(2, 'b', ['candidate-2-1', 'sha256-' + 'a' * 64 + '.sig']),
                version(3, 'c', ['main']),
            ],
            {},
        )
        assert _deleted_ids(_plan(registry)) == []

    def test_unexpected_listing_shapes_fail_closed(self):
        for broken in [
            {'id': 1, 'name': 'latest', 'created_at': OLD, 'metadata': {'container': {'tags': []}}},
            {'id': 1, 'name': digest('a'), 'created_at': OLD, 'metadata': {}},
            {'id': 1, 'name': digest('a'), 'created_at': OLD,
             'metadata': {'container': {'tags': ['bad tag']}}},
            {'id': True, 'name': digest('a'), 'created_at': OLD,
             'metadata': {'container': {'tags': []}}},
            {'id': 1, 'name': digest('a'), 'created_at': '2026-01-01T00:00:00',
             'metadata': {'container': {'tags': []}}},
        ]:
            with self.subTest(broken=broken):
                with self.assertRaises(ValueError):
                    list_versions('bifrost0x', 'webssh', runner=Registry([broken], {}))

    def test_duplicate_versions_fail_closed(self):
        registry = Registry([version(1, 'a', []), version(2, 'a', [])], {})
        with self.assertRaisesRegex(ValueError, 'duplicates'):
            list_versions('bifrost0x', 'webssh', runner=registry)

    def test_listing_paginates_until_a_short_page(self):
        versions = [version(index + 1, 'a', []) for index in range(100)]
        for index, item in enumerate(versions):
            item['name'] = 'sha256:' + f'{index:064x}'
        versions.append(version(101, 'f', []))
        registry = Registry(versions, {})
        assert len(list_versions('bifrost0x', 'webssh', runner=registry)) == 101
        assert [call[4].rsplit('page=', 1)[1] for call in registry.calls if call[0] == 'gh'] == ['1', '2']

    def test_unexpected_manifest_type_fails_closed(self):
        def runner(args, **kwargs):
            return SimpleNamespace(stdout=json.dumps({'schemaVersion': 2, 'mediaType': 'text/plain'}))

        with self.assertRaisesRegex(ValueError, 'Unexpected manifest type'):
            child_digests(IMAGE, digest('a'), runner=runner)

    def test_api_paths_reject_injected_names(self):
        for owner, package in [
            ('bifrost0x/../x', 'webssh'), ('-bad', 'webssh'), ('bifrost0x', 'Web SSH'),
        ]:
            with self.subTest(owner=owner, package=package):
                with self.assertRaises(ValueError):
                    list_versions(owner, package, runner=Registry([], {}))

    def test_apply_deletes_exactly_the_planned_version_ids(self):
        registry = Registry([], {})
        apply('bifrost0x', 'webssh', [{'id': 7}, {'id': 9}], runner=registry)
        assert registry.calls == [
            ['gh', 'api', '--method', 'DELETE', '/users/bifrost0x/packages/container/webssh/versions/7'],
            ['gh', 'api', '--method', 'DELETE', '/users/bifrost0x/packages/container/webssh/versions/9'],
        ]

    def test_an_image_assembled_just_after_the_cutoff_keeps_its_older_platforms(self):
        cutoff = NOW - MIN_AGE
        before, after = ((cutoff + timedelta(minutes=m)).isoformat() for m in (-5, 5))
        registry = Registry(
            [version(1, 'a', [], after), version(2, 'b', [], before), version(3, 'c', [], before),
             version(4, 'd', [], before)],
            {digest('a'): [digest('b'), digest('c')]},
            {digest('b'): {'os': 'linux', 'architecture': 'amd64'},
             digest('c'): {'os': 'linux', 'architecture': 'arm64'}},
        )
        assert _deleted_ids(_plan(registry)) == [4]

    def test_a_refusal_of_one_version_lets_the_others_go_on_and_fails_the_run(self):
        deletions = [{'id': 7}, {'id': 8}, {'id': 9}]
        with self.assertRaisesRegex(SystemExit, '1 of 3 versions were not deleted'):
            apply('bifrost0x', 'webssh', deletions, runner=refusing(8, stderr='gh: refused (HTTP 400)\n'))
        assert deletions == [
            {'id': 7, 'deleted': True}, {'id': 8, 'error': 'gh: refused (HTTP 400)'}, {'id': 9, 'deleted': True},
        ]

    def test_any_other_error_stops_and_reports_the_reason(self):
        for output, reason in (
            ({'stderr': 'gh: denied (HTTP 403)\n'}, 'gh: denied (HTTP 403)'),
            ({'output': 'only on stdout\n', 'stderr': ''}, 'only on stdout'),
            ({}, 'no output'),
        ):
            with self.subTest(reason=reason):
                deletions = [{'id': 7}, {'id': 8}, {'id': 9}]
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    apply('bifrost0x', 'webssh', deletions, runner=refusing(8, **output))
                assert caught.exception.__notes__ == [reason]
                assert deletions == [{'id': 7, 'deleted': True}, {'id': 8, 'error': reason}, {'id': 9}]

    def test_a_stalled_call_times_out_and_stops(self):
        def stall(arguments, **options):
            raise subprocess.TimeoutExpired(arguments, options['timeout'])

        deletions = [{'id': 7}, {'id': 8}]
        with self.assertRaises(subprocess.TimeoutExpired):
            apply('bifrost0x', 'webssh', deletions, runner=stall)
        assert 'timed out after 60 seconds' in deletions[0]['error']
        assert deletions[1] == {'id': 8}

    def test_the_evidence_names_what_a_stopped_run_deleted(self):
        planned = {'versions': 2, 'cutoff': 'x', 'deletions': [{'id': 7}, {'id': 8}]}
        module = 'scripts.prune_image_orphans.'
        with TemporaryDirectory() as folder:
            output = Path(folder) / 'plan.json'
            argv = ['prune', '--owner', 'bifrost0x', '--package', 'webssh', '--image', IMAGE,
                    '--apply', '--output', str(output)]
            with patch('sys.argv', argv), patch(module + 'list_versions', return_value=[]), \
                    patch(module + 'plan', return_value=planned), \
                    patch.object(apply, '__kwdefaults__', {'runner': refusing(8, stderr='gh: denied (HTTP 403)')}):
                with self.assertRaises(subprocess.CalledProcessError):
                    main()
            evidence = json.loads(output.read_text(encoding='utf-8'))
        assert evidence['applied'] is False
        assert evidence['deletions'] == [{'id': 7, 'deleted': True}, {'id': 8, 'error': 'gh: denied (HTTP 403)'}]

    def test_retention_workflow_shares_the_publisher_lock_and_defaults_to_dry_run(self):
        workflows = Path(__file__).resolve().parents[1] / '.github/workflows'
        retention = (workflows / 'image-retention.yml').read_text(encoding='utf-8')
        publish = (workflows / 'docker-publish.yml').read_text(encoding='utf-8')
        lock = 'group: image-publish-${{ github.repository }}'
        assert lock in publish and lock in retention
        assert 'permissions: {}' in retention
        assert retention.count('packages: write') == 1
        assert "if: github.ref == 'refs/heads/main'" in retention
        dispatch = retention.split('workflow_dispatch:', 1)[1].split('permissions:', 1)[0]
        assert 'default: false' in dispatch
        assert "APPLY: ${{ github.event_name == 'schedule' || inputs.apply }}" in retention
        assert 'persist-credentials: false' in retention
