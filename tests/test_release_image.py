"""Release promotion must preserve the tested, scanned image identity."""

from copy import deepcopy
import hashlib
import json
import subprocess
from types import SimpleNamespace


from scripts.release_image import inspect_candidate, promote, validate_index
from tests.support import ToolTestCase


IMAGE = 'ghcr.io/bifrost0x/webssh'
REVISION = '1' * 40
DIGEST = 'sha256:' + 'a' * 64
AMD64 = 'sha256:' + 'b' * 64
ARM64 = 'sha256:' + 'c' * 64
INDEX = {
    'schemaVersion': 2,
    'mediaType': 'application/vnd.oci.image.index.v1+json',
    'manifests': [
        {'digest': AMD64, 'platform': {'os': 'linux', 'architecture': 'amd64'}},
        {'digest': ARM64, 'platform': {'os': 'linux', 'architecture': 'arm64'}},
        {'digest': 'sha256:' + 'd' * 64,
         'platform': {'os': 'unknown', 'architecture': 'unknown'},
         'annotations': {'vnd.docker.reference.type': 'attestation-manifest',
                         'vnd.docker.reference.digest': AMD64}},
        {'digest': 'sha256:' + 'e' * 64,
         'platform': {'os': 'unknown', 'architecture': 'unknown'},
         'annotations': {'vnd.docker.reference.type': 'attestation-manifest',
                         'vnd.docker.reference.digest': ARM64}},
    ],
}
LATEST_RAW = json.dumps({**INDEX, 'annotations': {'org.opencontainers.image.title': 'WebSSH'}})
LATEST = 'sha256:' + hashlib.sha256(LATEST_RAW.encode()).hexdigest()


class Registry:
    def __init__(self):
        self.calls = []
        self.index = deepcopy(INDEX)
        self.revisions = {'amd64': REVISION, 'arm64': REVISION}
        self.published_digest = DIGEST
        self.main_revision = REVISION
        self.latest_manifests = None

    def writes(self):
        return [call for call in self.calls if call[3] == 'create' and '--dry-run' not in call]

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        assert kwargs['check'] is True
        assert kwargs.get('shell', False) is False
        if args[:3] == ['git', 'ls-remote', '--exit-code']:
            assert args[3:] == ['origin', 'refs/heads/main']
            return SimpleNamespace(stdout=self.main_revision + '\trefs/heads/main\n')
        assert args[:3] == ['docker', 'buildx', 'imagetools']
        if '--dry-run' in args:
            return SimpleNamespace(stdout=json.dumps({
                **self.index, 'manifests': self.latest_manifests or self.index['manifests'],
                'annotations': {'org.opencontainers.image.title': 'WebSSH'}}) + '\n')
        if args[3] == 'create':
            return SimpleNamespace(stdout='')
        reference = args[-1]
        if '--raw' in args:
            return SimpleNamespace(stdout=json.dumps(self.index))
        template = args[args.index('--format') + 1]
        if template == '{{.Manifest.Digest}}':
            digest = DIGEST if '@' in reference else self.published_digest
            if reference == IMAGE + ':latest' and digest == DIGEST:
                digest = LATEST
            return SimpleNamespace(stdout=digest + '\n')
        assert template == '{{json .Image}}'
        arch = 'amd64' if reference.endswith(AMD64) else 'arm64'
        return SimpleNamespace(stdout=json.dumps({
            'architecture': arch, 'os': 'linux',
            'config': {'Labels': {'org.opencontainers.image.revision': self.revisions[arch]}},
        }))


class PublishedRegistry(Registry):
    """Registry whose release tag holds `existing` until the promotion writes."""

    def __init__(self, existing):
        super().__init__()
        self.existing = existing
        self.created = False

    def __call__(self, args, **kwargs):
        if args[:4] == ['docker', 'buildx', 'imagetools', 'create'] and '--dry-run' not in args:
            self.created = True
        if (args[:4] == ['docker', 'buildx', 'imagetools', 'inspect'] and '@' not in args[-1]
                and not self.created and args[-1].endswith(':2.4.0')):
            self.calls.append(args)
            if isinstance(self.existing, Exception):
                raise self.existing
            return SimpleNamespace(stdout=self.existing + '\n')
        return super().__call__(args, **kwargs)


class NativeRegistry(Registry):
    """Registry fixture with one immutable attested index per native build."""

    def __init__(self):
        super().__init__()
        self.native = {
            'sha256:' + '6' * 64: {**deepcopy(INDEX), 'manifests': [deepcopy(INDEX['manifests'][i]) for i in (0, 2)]},
            'sha256:' + '7' * 64: {**deepcopy(INDEX), 'manifests': [deepcopy(INDEX['manifests'][i]) for i in (1, 3)]},
        }
        self.drop_attestation = False
        self.change_attestation = False

    def __call__(self, args, **kwargs):
        if args[:3] == ['docker', 'buildx', 'imagetools'] and args[3] == 'inspect':
            reference = args[-1]
            candidate_digest = reference.partition('@')[2]
            if candidate_digest in self.native:
                self.calls.append(args)
                if '--raw' in args:
                    return SimpleNamespace(stdout=json.dumps(self.native[candidate_digest]))
                return SimpleNamespace(stdout=candidate_digest)
        if args[:4] == ['docker', 'buildx', 'imagetools', 'create']:
            if ':candidate-' in ' '.join(args):
                self.index['manifests'] = [deepcopy(d) for index in self.native.values() for d in index['manifests']]
                if self.drop_attestation:
                    self.index['manifests'].pop()
                if self.change_attestation:
                    self.index['manifests'][-1]['digest'] = 'sha256:' + '8' * 64
        return super().__call__(args, **kwargs)


def native_evidence(registry):
    from scripts import release_image
    return [release_image.inspect_platform(
        IMAGE, digest, REVISION, 'linux/' + arch, '123', '2', runner=registry,
    ) for digest, arch in zip(registry.native, ('amd64', 'arm64'))]


class ReleaseImageTest(ToolTestCase):
    def test_promotion_copies_one_complete_index_without_rebuilding(self):
        registry = Registry()
        tags = [IMAGE + ':2.4.0', IMAGE + ':2.4', IMAGE + ':latest']
        evidence = promote(IMAGE, DIGEST, REVISION, tags, attested_latest=LATEST, runner=registry)
        copy, latest = registry.writes()
        assert copy[4:] == ['--tag', tags[0], '--tag', tags[1], IMAGE + '@' + DIGEST]
        assert latest[4:] == ['--tag', tags[2], '--annotation',
                              'index:org.opencontainers.image.title=WebSSH', IMAGE + '@' + DIGEST]
        assert evidence['latest_digest'] == LATEST
        assert evidence['digest'] == DIGEST
        assert evidence['revision'] == REVISION
        assert evidence['platforms'] == {'linux/amd64': AMD64, 'linux/arm64': ARM64}
        assert evidence['tags'] == tags
        assert all(call[:3] == ['docker', 'buildx', 'imagetools'] for call in registry.calls)

    def test_latest_is_only_written_as_the_attested_index(self):
        for attested in [None, DIGEST, 'sha256:' + 'f' * 64]:
            with self.subTest(attested=attested):
                registry = Registry()
                with self.assertRaisesRegex(ValueError, 'attested'):
                    promote(IMAGE, DIGEST, REVISION, [IMAGE + ':main', IMAGE + ':latest'],
                            attested_latest=attested, runner=registry)
                assert registry.writes() == []

    def test_the_latest_index_keeps_every_checked_descriptor(self):
        registry = Registry()
        registry.latest_manifests = INDEX['manifests'][:-1]
        with self.assertRaisesRegex(ValueError, 'descriptors'):
            promote(IMAGE, DIGEST, REVISION, [IMAGE + ':main', IMAGE + ':latest'],
                    attested_latest=LATEST, runner=registry)
        assert registry.writes() == []

    def test_invalid_candidate_never_reaches_tag_publication(self):
        for change in ['missing-arm', 'duplicate-amd', 'unexpected-os', 'missing-attestation', 'bad-digest']:
            with self.subTest(change=change):
                registry = Registry()
                if change == 'missing-arm':
                    registry.index['manifests'].pop(1)
                elif change == 'duplicate-amd':
                    registry.index['manifests'].append(deepcopy(INDEX['manifests'][0]))
                elif change == 'unexpected-os':
                    registry.index['manifests'][1]['platform']['os'] = 'windows'
                elif change == 'missing-attestation':
                    registry.index['manifests'].pop()
                else:
                    registry.index['manifests'][0]['digest'] = 'latest'
                with self.assertRaises(ValueError):
                    promote(IMAGE, DIGEST, REVISION, [IMAGE + ':latest'], attested_latest=LATEST, runner=registry)
                assert not any(call[3] == 'create' for call in registry.calls)

    def test_both_architectures_must_belong_to_the_verified_commit(self):
        registry = Registry()
        registry.revisions['arm64'] = '2' * 40
        with self.assertRaisesRegex(ValueError, 'revision'):
            promote(IMAGE, DIGEST, REVISION, [IMAGE + ':latest'], attested_latest=LATEST, runner=registry)
        assert not any(call[3] == 'create' for call in registry.calls)

    def test_tags_are_bounded_and_stay_in_the_candidate_repository(self):
        for tags in [[], ['another/image:latest'], [IMAGE + ':latest\n--append'], [IMAGE + ':x', IMAGE + ':x']]:
            with self.subTest(tags=tags):
                registry = Registry()
                with self.assertRaises(ValueError):
                    promote(IMAGE, DIGEST, REVISION, tags, runner=registry)
                assert registry.calls == []

    def test_wrong_published_digest_is_reported_as_failure(self):
        registry = Registry()
        registry.published_digest = 'sha256:' + 'f' * 64
        with self.assertRaisesRegex(ValueError, 'digest'):
            promote(IMAGE, DIGEST, REVISION, [IMAGE + ':latest'], attested_latest=LATEST, runner=registry)

    def test_inspection_is_read_only_and_records_both_child_digests(self):
        registry = Registry()
        evidence = inspect_candidate(IMAGE, DIGEST, REVISION, runner=registry)
        assert evidence['immutable_ref'] == IMAGE + '@' + DIGEST
        assert evidence['platforms'] == validate_index(INDEX)
        assert all(call[3] == 'inspect' for call in registry.calls)

    def test_stale_or_invalid_main_never_reaches_promotion(self):
        for current_main in ['2' * 40, '', 'invalid']:
            with self.subTest(current_main=current_main):
                registry = Registry()
                registry.main_revision = current_main
                with self.assertRaisesRegex(ValueError, 'main'):
                    promote(IMAGE, DIGEST, REVISION, [IMAGE + ':main'],
                            require_current_main=True, runner=registry)
                assert not any(call[0] == 'docker' and call[3] == 'create' for call in registry.calls)

    def test_current_main_is_rechecked_after_inspection_before_tag_writes(self):
        registry = Registry()
        promote(IMAGE, DIGEST, REVISION, [IMAGE + ':main'],
                require_current_main=True, runner=registry)
        guard = next(i for i, call in enumerate(registry.calls) if call[0] == 'git')
        create = next(i for i, call in enumerate(registry.calls) if call[3] == 'create')
        assert guard == create - 1
        assert all(call[3] == 'inspect' for call in registry.calls[:guard])

    def test_version_tag_promotion_does_not_require_current_main(self):
        registry = Registry()
        registry.main_revision = '2' * 40
        promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4.0'], runner=registry)
        assert all(call[0] == 'docker' for call in registry.calls)

    def test_a_release_tag_naming_another_image_is_never_moved(self):
        registry = PublishedRegistry('sha256:' + 'f' * 64)
        with self.assertRaisesRegex(ValueError, 'already names another image'):
            promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4.0', IMAGE + ':2.4', IMAGE + ':latest'],
                    attested_latest=LATEST, runner=registry)
        assert not registry.created

    def test_a_rerun_of_the_same_release_may_write_its_tags_again(self):
        registry = PublishedRegistry(DIGEST)
        promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4.0', IMAGE + ':latest'],
                    attested_latest=LATEST, runner=registry)
        assert registry.created

    def test_a_new_release_tag_is_written(self):
        missing = subprocess.CalledProcessError(1, 'docker', stderr=f'ERROR: {IMAGE}:2.4.0: not found')
        registry = PublishedRegistry(missing)
        promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4.0'], runner=registry)
        assert registry.created

    def test_an_unreadable_release_tag_stops_the_promotion(self):
        for stderr in [
            'ERROR: unauthorized',
            'ERROR: dial tcp: lookup ghcr.io: no such host',
            'ERROR: unexpected status from HEAD request: 404 Not Found',
            'ERROR: proxy: not found',
        ]:
            with self.subTest(stderr=stderr):
                failure = subprocess.CalledProcessError(1, 'docker', stderr=stderr)
                registry = PublishedRegistry(failure)
                with self.assertRaisesRegex(ValueError, 'could not be read'):
                    promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4.0'], runner=registry)
                assert not registry.created

    def test_a_registry_answer_for_a_missing_tag_allows_publication(self):
        for stderr in ['ERROR: MANIFEST_UNKNOWN: manifest unknown', 'ERROR: NAME_UNKNOWN: repository name not known to registry']:
            with self.subTest(stderr=stderr):
                registry = PublishedRegistry(subprocess.CalledProcessError(1, 'docker', stderr=stderr))
                promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4.0'], runner=registry)
                assert registry.created

    def test_rolling_tags_move_without_the_release_check(self):
        registry = PublishedRegistry('sha256:' + 'f' * 64)
        promote(IMAGE, DIGEST, REVISION, [IMAGE + ':2.4', IMAGE + ':latest'],
                    attested_latest=LATEST, runner=registry)
        assert registry.created

    def test_native_platform_evidence_binds_full_index_child_commit_and_attempt(self):
        registry = NativeRegistry()
        evidence = native_evidence(registry)
        assert evidence[0]['platforms'] == {'linux/amd64': AMD64}
        assert evidence[0]['run_id'] == '123'
        assert evidence[0]['run_attempt'] == '2'
        assert evidence[0]['digest'] == next(iter(registry.native))
        assert evidence[0]['revision'] == REVISION
        assert all(call[3] == 'inspect' for call in registry.calls)

    def test_assembly_preserves_exact_native_descriptors_before_promotion(self):
        from scripts import release_image
        registry = NativeRegistry()
        evidence = native_evidence(registry)
        combined = release_image.assemble(IMAGE, REVISION, evidence, '123', '2', runner=registry)
        assert combined['digest'] == DIGEST
        assert combined['platforms'] == {'linux/amd64': AMD64, 'linux/arm64': ARM64}
        assert combined['latest_digest'] == release_image.latest_digest(combined, runner=registry)
        creates = registry.writes()
        assert creates == [[
            'docker', 'buildx', 'imagetools', 'create', '--tag', IMAGE + ':candidate-123-2',
            *[item['immutable_ref'] for item in evidence],
        ]]
        promote(IMAGE, combined['digest'], REVISION, [IMAGE + ':main'], runner=registry)
        assert registry.index['manifests'] == [d for index in registry.native.values() for d in index['manifests']]

    def test_debug_assembly_keeps_its_own_candidate_tag(self):
        from scripts import release_image
        registry = NativeRegistry()
        evidence = native_evidence(registry)
        release_image.assemble(IMAGE, REVISION, evidence, '123', '2', variant='debug', runner=registry)
        creates = [call for call in registry.calls if call[3] == 'create']
        assert [call[5] for call in creates] == [IMAGE + ':candidate-123-2-debug']
        with self.assertRaisesRegex(ValueError, 'Unknown image variant'):
            release_image.assemble(IMAGE, REVISION, evidence, '123', '2', variant='latest', runner=registry)

    def test_mismatched_platform_evidence_cannot_write_even_a_candidate_tag(self):
        for field, value in [
            ('repository', 'ghcr.io/another/image'), ('revision', '2' * 40),
            ('run_id', '456'), ('run_attempt', '3'), ('digest', AMD64),
            ('immutable_ref', IMAGE + ':main'), ('platforms', {'linux/amd64': ARM64}),
        ]:
            with self.subTest(field=field, value=value):
                from scripts import release_image
                registry = NativeRegistry()
                evidence = native_evidence(registry)
                evidence[0][field] = value
                with self.assertRaises(ValueError):
                    release_image.assemble(IMAGE, REVISION, evidence, '123', '2', runner=registry)
                assert not any(call[3] == 'create' for call in registry.calls)

    def test_incomplete_native_candidates_are_rejected_before_assembly(self):
        for change in ['missing', 'duplicate', 'extra', 'missing-attestation', 'wrong-revision']:
            with self.subTest(change=change):
                from scripts import release_image
                registry = NativeRegistry()
                evidence = native_evidence(registry)
                if change == 'missing':
                    evidence.pop()
                elif change == 'duplicate':
                    evidence[1] = evidence[0]
                elif change == 'extra':
                    evidence.append(evidence[0])
                elif change == 'missing-attestation':
                    registry.native[evidence[1]['digest']]['manifests'].pop()
                else:
                    registry.revisions['arm64'] = '2' * 40
                with self.assertRaises(ValueError):
                    release_image.assemble(IMAGE, REVISION, evidence, '123', '2', runner=registry)
                assert not any(call[3] == 'create' for call in registry.calls)

    def test_assembly_that_loses_attestation_cannot_be_promoted(self):
        from scripts import release_image
        registry = NativeRegistry()
        evidence = native_evidence(registry)
        registry.drop_attestation = True
        with self.assertRaisesRegex(ValueError, 'attestation'):
            combined = release_image.assemble(IMAGE, REVISION, evidence, '123', '2', runner=registry)
            promote(IMAGE, combined['digest'], REVISION, [IMAGE + ':main'], runner=registry)
        creates = [call for call in registry.calls if call[3] == 'create']
        assert len(creates) == 1
        assert IMAGE + ':main' not in creates[0]

    def test_invalid_run_identity_cannot_create_candidate_tags(self):
        for run_id, attempt in [('123/main', '2'), ('123', '0'), ('', '1')]:
            with self.subTest(run_id=run_id, attempt=attempt):
                from scripts import release_image
                registry = NativeRegistry()
                with self.assertRaises(ValueError):
                    release_image.assemble(IMAGE, REVISION, native_evidence(registry), run_id, attempt, runner=registry)
                assert not any(call[3] == 'create' for call in registry.calls)

    def test_retry_can_reuse_successful_native_build_from_prior_attempt_of_same_run(self):
        from scripts import release_image
        registry = NativeRegistry()
        evidence = native_evidence(registry)
        evidence[0]['run_attempt'] = '1'
        combined = release_image.assemble(IMAGE, REVISION, evidence, '123', '2', runner=registry)
        assert combined['platforms'] == {'linux/amd64': AMD64, 'linux/arm64': ARM64}

    def test_assembly_cannot_substitute_another_attestation_for_a_checked_descriptor(self):
        from scripts import release_image
        registry = NativeRegistry()
        evidence = native_evidence(registry)
        registry.change_attestation = True
        with self.assertRaisesRegex(ValueError, 'descriptors'):
            combined = release_image.assemble(IMAGE, REVISION, evidence, '123', '2', runner=registry)
            promote(IMAGE, combined['digest'], REVISION, [IMAGE + ':main'], runner=registry)
        creates = [call for call in registry.calls if call[3] == 'create']
        assert len(creates) == 1
        assert IMAGE + ':main' not in creates[0]
