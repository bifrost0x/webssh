"""The release version, the newest release notes and the tag guard agree."""

from pathlib import Path
import re
from tests.support import ToolTestCase


ROOT = Path(__file__).resolve().parents[1]


# Versions whose release notes exist but that were never tagged or
# published; their changes ship with the next release.
UNPUBLISHED = {'3.4.4'}


def _release_key(path):
    return tuple(int(part) for part in path.stem[1:].split('.'))


def dockerfile_version():
    dockerfile = (ROOT / 'Dockerfile').read_text(encoding='utf-8')
    versions = set(re.findall(r'^ARG VERSION=(\S+)$', dockerfile, re.MULTILINE))
    assert len(versions) == 1, versions
    version, = versions
    return version


class ReleaseVersionTest(ToolTestCase):
    def test_dockerfile_stages_share_one_release_version(self):
        assert re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', dockerfile_version())

    def test_version_matches_the_newest_release_notes(self):
        notes = sorted((ROOT / 'docs/releases').glob('v*.*.*.md'), key=_release_key)
        assert notes[-1].name == f'v{dockerfile_version()}.md'
        assert not list((ROOT / 'docs').glob('release-notes*.md'))

    def test_tag_build_refuses_a_tag_that_differs_from_the_version(self):
        workflow = (ROOT / '.github/workflows/docker-publish.yml').read_text(encoding='utf-8')
        assert "sed -n 's/^ARG VERSION=//p' Dockerfile | sort -u" in workflow
        assert '"$GITHUB_REF_NAME" != "v$version"' in workflow

    def test_unpublished_versions_have_release_notes(self):
        for version in UNPUBLISHED:
            assert (ROOT / f'docs/releases/v{version}.md').is_file(), version
            assert version != dockerfile_version()

    def test_rollback_check_starts_the_release_before_this_one(self):
        # tests/image/rollback.sh returns to the newest published release before
        # the version of this checkout; a new release moves the pin with it, by
        # digest. Once the version of this checkout is published, the pin may
        # name it (the workflow checks that the image of the tag exists).
        # Unpublished versions have no image to return to.
        notes = sorted((ROOT / 'docs/releases').glob('v*.*.*.md'), key=_release_key)
        published = [n.stem[1:] for n in notes[:-1] if n.stem[1:] not in UNPUBLISHED]
        allowed = {published[-1]}
        if notes[-1].stem[1:] == dockerfile_version():
            allowed.add(dockerfile_version())
        script = (ROOT / 'tests/image/rollback.sh').read_text(encoding='utf-8')
        pin = re.search(r'^OLD_IMG=\$\{OLD_IMG:-(\S+)\}$', script, re.MULTILINE)
        assert pin, 'rollback.sh has no default OLD_IMG'
        match = re.fullmatch(r'ghcr\.io/bifrost0x/webssh:([0-9.]+)@sha256:[0-9a-f]{64}', pin.group(1))
        assert match and match.group(1) in allowed, (pin.group(1), allowed)
        workflow = (ROOT / '.github/workflows/tests.yml').read_text(encoding='utf-8')
        assert 'run: tests/image/rollback.sh' in workflow
