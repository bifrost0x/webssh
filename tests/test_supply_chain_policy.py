"""Policy checks for immutable CI and container build inputs."""

from datetime import date
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tests.support import ToolTestCase


ROOT = Path(__file__).resolve().parents[1]
IMAGE_DIGEST = re.compile(r'@sha256:[0-9a-f]{64}(?:\s|$)')


def _dockerfile_stages(dockerfile):
    """Map each FROM line of a Dockerfile to the stage names defined before it."""
    stages, names = [], []
    for line in dockerfile.read_text(encoding='utf-8').splitlines():
        match = re.match(r'FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?', line.strip())
        if match:
            stages.append((line.strip(), match.group(1), tuple(names)))
            if match.group(2):
                names.append(match.group(2))
    return stages


def _dockerignore_regex(pattern):
    """The pattern syntax of moby/patternmatcher, which BuildKit applies."""
    out, i = '^', 0
    while i < len(pattern):
        char = pattern[i]
        if char == '*':
            if pattern[i + 1:i + 2] == '*':
                i += 1
                if pattern[i + 1:i + 2] == '/':
                    i += 1
                    out += '(.*/)?'
                else:
                    out += '.*'
            else:
                out += '[^/]*'
        elif char == '?':
            out += '[^/]'
        elif char == '[':
            end = pattern.index(']', i)
            out += pattern[i:end + 1]
            i = end
        else:
            out += re.escape(char)
        i += 1
    return re.compile(out + '$')


def _dockerignore_excludes(lines, name):
    """Whether the build context leaves out name (patternmatcher.MatchesUsingParentResults)."""
    patterns = []
    for line in lines:
        negate = line.startswith('!')
        cleaned = os.path.normpath(line[1:] if negate else line).lstrip('/')
        patterns.append((negate, _dockerignore_regex(cleaned)))
    parts = name.split('/')
    paths = ['/'.join(parts[:depth]) for depth in range(1, len(parts) + 1)]
    excluded = False
    # BuildKit walks the tree: a pattern that matches a directory matches
    # everything below it, and the last matching pattern decides.
    for negate, regex in patterns:
        if any(regex.match(path) for path in paths):
            excluded = not negate
    return excluded


class SupplyChainPolicyTest(ToolTestCase):
    def test_container_build_inputs_and_ci_services_are_digest_pinned(self):
        dockerfiles = [
            ROOT / 'Dockerfile',
            ROOT / 'tests' / 'integration' / 'herdr' / 'Dockerfile',
            ROOT / 'tests' / 'native' / 'Dockerfile',
            *sorted((ROOT / 'tests' / 'lab' / 'images').glob('*/Dockerfile')),
        ]
        for dockerfile in dockerfiles:
            stages = _dockerfile_stages(dockerfile)
            assert stages, dockerfile
            for line, image, earlier in stages:
                # scratch and earlier stages (possibly selected by a build
                # argument such as herdr-${TARGETARCH}) pull nothing.
                local = image == 'scratch' or any(
                    re.fullmatch(re.sub(r'\\\$\\\{[A-Z_]+\\\}', '.+', re.escape(image)), name)
                    for name in earlier
                )
                assert local or IMAGE_DIGEST.search(line), (dockerfile, line)

        check = (ROOT / 'tests' / 'image' / 'check.sh').read_text(encoding='utf-8')
        references = re.findall(r'^[A-Z_]+=([a-z0-9./-]+:[^\s@]+@\S+)$', check, re.MULTILINE)
        assert len(references) == 2
        assert all(IMAGE_DIGEST.search(reference) for reference in references)

    def test_container_build_applies_available_base_image_security_updates(self):
        """The CA bundle is the only distribution package that reaches the image."""
        dockerfile = (ROOT / 'Dockerfile').read_text(encoding='utf-8')

        assert dockerfile.count('apk upgrade --no-cache ca-certificates-bundle') == 1
        assert not re.search(r'\b(?:apt-get|apk add|pip3? install)\b', dockerfile)

    def test_scanned_and_published_images_refresh_os_packages_per_ci_attempt(self):
        """A cached package upgrade must not hide newly available security updates."""
        dockerfile = (ROOT / 'Dockerfile').read_text(encoding='utf-8')
        stages = [
            stage for stage in re.split(r'^FROM ', dockerfile, flags=re.MULTILINE)[1:]
            if 'apk upgrade' in stage
        ]
        assert len(stages) == 1
        assert stages[0].index('ARG OS_PACKAGE_REFRESH=local') < stages[0].index(
            'RUN apk upgrade'
        )

    def test_docker_image_declares_the_source_revision_label(self):
        dockerfile = (ROOT / 'Dockerfile').read_text(encoding='utf-8')

        runtime = dockerfile.split('\nFROM scratch AS runtime\n', 1)[1].split('\nFROM ', 1)[0]
        label = re.search(r'^LABEL (?:.*\\\n)*.*$', runtime, re.MULTILINE).group(0)

        assert 'ARG VCS_REF=unknown' in runtime
        assert re.search(r'\borg\.opencontainers\.image\.revision=\$VCS_REF\b', label)

    def test_runtime_image_excludes_repository_only_tooling(self):
        """The build context is an allowlist; every COPY source must be on it."""
        lines = [
            line.strip()
            for line in (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]
        # The allowlist directly follows '*'; later '!' lines re-include
        # license notices that a denylist entry would drop.
        first_exclusion = next(index for index, line in enumerate(lines[1:], 1) if not line.startswith('!'))
        allowed = {line[1:].rstrip('/') for line in lines[1:first_exclusion]}

        assert lines[0] == '*'
        assert allowed == {
            'go.mod',
            'go.sum',
            'cmd',
            'internal',
            'static',
            'third_party/go-smb2',
            'scripts/stage-webassets.sh',
            'LICENSE',
            'NOTICE',
            'THIRD-PARTY-NOTICES',
        }
        # Exclusions after the allowlist win over it.
        last_include = first_exclusion - 1
        # static/ is embedded and served without sign-in: the stray secrets
        # that 3.3 kept out of every image stay out at any depth.
        assert {
            '**/.env',
            '**/.env.*',
            '**/.git',
            '**/.ssh',
            '**/secrets',
            '**/secret_key',
            '**/known_hosts',
            '**/id_rsa*',
            '**/id_dsa*',
            '**/id_ecdsa*',
            '**/id_ed25519*',
            '**/*.db',
            '**/*.db-*',
            '**/*.sqlite*',
            '**/*.pem',
            '**/*.key',
            '**/*.p12',
            '**/*.pfx',
            '**/*.log',
            '**/*.bak',
            '**/*.backup',
            '**/*.orig',
            '**/*.tmp',
        } <= set(lines[last_include + 1:])

        dockerfile = (ROOT / 'Dockerfile').read_text(encoding='utf-8')
        assert not re.search(r'^COPY\s+\.\s', dockerfile, re.MULTILINE)
        copies = re.findall(r'^COPY\s+(?!--from=)((?:--\S+\s+)*)(.+)$', dockerfile, re.MULTILINE)
        assert copies
        for _flags, arguments in copies:
            for source in arguments.split()[:-1]:
                source = source.removeprefix('./').rstrip('/')
                assert any(source == entry or source.startswith(entry + '/') for entry in allowed), source

    def test_build_context_leaves_out_working_copy_files(self):
        """static/ is embedded and served without sign-in; notes, agent files and
    data directories of a working copy must not reach the image."""
        lines = [
            line.strip()
            for line in (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]
        planted = ['static/CLAUDE.md', 'static/AGENTS.md', 'static/js/CLAUDE.md', 'static/plans/p.md',
                   'static/plans/todo.txt', 'static/data/users.json', 'static/js/data/users.json',
                   'static/instance/config.json', 'static/.claude/settings.json', 'static/notes.md',
                   'static/vendor/notes.md', 'static/review-x.md', 'static/images/theme-backgrounds/source.png',
                   'internal/CLAUDE.md', 'internal/plans/p.md', 'cmd/webssh/data/users.json',
                   'static/.env', 'static/webssh.db', 'static/js/id_ed25519', 'static/debug.log',
                   'CLAUDE.md', 'AGENTS.md', 'plans/p.md', 'data/users.json', 'tests/e2e/seed.json']
        for name in planted:
            assert _dockerignore_excludes(lines, name), name

        tracked = subprocess.run(
            ['git', 'ls-files', 'static', 'cmd', 'internal', 'third_party/go-smb2'],
            check=True, cwd=ROOT, capture_output=True, text=True,
        ).stdout.split()
        assert tracked
        left_out = {'static/images/theme-backgrounds/README.md'}
        for name in tracked:
            if (name in left_out or name.endswith('_test.go') or '/testdata/' in name
                    or (name.endswith('.md') and not name.startswith('static/'))):
                continue
            assert not _dockerignore_excludes(lines, name), name

    def test_runtime_image_is_scratch_without_shell_or_package_manager(self):
        dockerfile = (ROOT / 'Dockerfile').read_text(encoding='utf-8')

        assert re.search(r'^FROM scratch AS runtime$', dockerfile, re.MULTILINE)
        assert re.search(r'^FROM runtime AS release$', dockerfile, re.MULTILINE)
        assert dockerfile.rstrip().splitlines()[-1] == 'FROM runtime AS release'
        release = dockerfile.split('\nFROM runtime AS release\n', 1)[1]
        assert 'COPY' not in release and 'RUN' not in release
        assert 'USER 1000:1000' in dockerfile

    def test_trivy_suppressions_are_justified_and_expire(self):
        policy = json.loads(
            (ROOT / '.trivyignore.yaml').read_text(encoding='utf-8')
        )
        assert set(policy) == {'vulnerabilities'}
        assert isinstance(policy['vulnerabilities'], list)
        for suppression in policy['vulnerabilities']:
            assert set(suppression) == {'id', 'statement', 'expired_at'}
            assert re.fullmatch(r'(?:CVE|GHSA)-[A-Za-z0-9-]+', suppression['id'])
            assert suppression['statement'].strip()
            assert date.fromisoformat(suppression['expired_at']) >= date.today()

    def test_opt_in_hardening_preserves_restrictions_and_ldap_mounts(self):
        docker = shutil.which('docker')
        if docker is None:
            self.skipTest('Docker Compose CLI is unavailable')
        environment = dict(os.environ, WEBSSH_ORIGIN='https://ssh.example.com',
                           WEBSSH_PIDS_LIMIT='768', WEBSSH_MEMORY_LIMIT='3g')
        for ldap in (False, True):
            arguments = [docker, 'compose', '-f', 'docker-compose.yml']
            if ldap:
                arguments.extend(['-f', 'docker-compose.ldap.yml'])
            arguments.extend(['-f', 'docker-compose.production.yml',
                              '-f', 'docker-compose.hardened.yml', 'config', '--format', 'json'])
            result = subprocess.run(arguments, cwd=ROOT, env=environment,
                                    capture_output=True, text=True, timeout=30)
            assert result.returncode == 0, result.stderr
            service = json.loads(result.stdout)['services']['webssh']
            assert service['read_only'] is True
            assert service['cap_drop'] == ['ALL']
            assert service['security_opt'] == ['no-new-privileges:true']
            assert int(service['pids_limit']) == 768
            assert int(service['mem_limit']) == 3 * 1024 ** 3
            assert service['ports'][0]['host_ip'] == '127.0.0.1'
            assert len(service['ports']) == 1
            for mount in service['tmpfs']:
                assert all(option in mount for option in ('noexec', 'nosuid', 'nodev', 'size='))
            assert any(mount.startswith('/tmp:') for mount in service['tmpfs'])
            volumes = {volume['target']: volume for volume in service['volumes']}
            assert not volumes['/app/data'].get('read_only', False)
            assert not volumes['/app/recovery'].get('read_only', False)
            if ldap:
                assert service['environment']['LDAP_ENABLED'] == 'true'
                assert volumes['/run/webssh-auth']['read_only'] is True
            else:
                assert '/run/webssh-auth' not in volumes

    def test_release_archives_carry_the_systemd_files(self):
        script = (ROOT / 'scripts' / 'build-release-binaries.sh').read_text(encoding='utf-8')
        for path in (
            'deploy/systemd/webssh.service',
            'deploy/systemd/webssh.env.example',
            'deploy/systemd/webssh.service.d/zzzz-webssh-sandbox.conf',
        ):
            assert (ROOT / path).is_file()
            assert f'"$src/{path}"' in script
        # The drop-in must sort after zzz-lxc-service.conf of LXC images.
        assert 'zzzz-webssh-sandbox.conf' > 'zzz-lxc-service.conf'
        unit = (ROOT / 'deploy' / 'systemd' / 'webssh.service').read_text(encoding='utf-8')
        dropin = (ROOT / 'deploy' / 'systemd' / 'webssh.service.d' / 'zzzz-webssh-sandbox.conf').read_text(encoding='utf-8')
        restored = [line for line in dropin.splitlines() if '=' in line and not line.startswith('#')]
        assert sorted(restored) == sorted([
            'NoNewPrivileges=yes', 'ProtectProc=invisible',
            'ProtectKernelTunables=yes', 'ProtectControlGroups=yes',
        ])
        # Automation reads the boot id below /proc/sys to recognise its own host.
        assert 'ProcSubset=' not in unit
        # The drop-in restores the values of the unit and loosens nothing.
        for line in restored:
            assert f'\n{line}\n' in unit

    def test_staged_web_assets_leave_stray_secrets_out(self):
        tmp_path = self.tmp_path()
        """A binary built outside Docker embeds what the staging script copies."""
        (tmp_path / 'scripts').mkdir()
        shutil.copy(ROOT / 'scripts' / 'stage-webassets.sh', tmp_path / 'scripts' / 'stage-webassets.sh')
        static = tmp_path / 'static'
        kept = ['index.html', 'js/app.js', 'css/site.css', 'images/logo.svg']
        stray = ['.env', 'js/.env.local', 'known_hosts', 'js/id_ed25519', 'js/id_rsa.pub', 'css/site.css.orig',
                 'webssh.db', 'data/app.sqlite3', 'certs/server.pem', 'certs/server.key', 'debug.log',
                 'js/app.js.swp', 'js/app.js~', '.DS_Store', 'secret_key', 'backup/old.bak',
                 'CLAUDE.md', 'AGENTS.md', 'js/CLAUDE.md', 'plans/p.md', 'notes.md', 'data/users.json',
                 'js/data/users.json', 'instance/config.json', '.claude/settings.json', 'plans/todo.txt',
                 'images/theme-backgrounds/source.png', 'images/theme-backgrounds/README.md']
        kept += ['vendor/UI-FONTS.md', 'vendor/terminal-fonts/README.md',
                 'vendor/terminal-fonts/licenses/Hack/LICENSE.md', 'icons/services/LICENSE.md',
                 'images/theme-backgrounds/dawn.webp']
        for name in kept + stray:
            path = static / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('x', encoding='utf-8')
        (static / '.ssh').mkdir()
        (static / '.ssh' / 'config').write_text('x', encoding='utf-8')

        subprocess.run(['sh', str(tmp_path / 'scripts' / 'stage-webassets.sh')], check=True, cwd=tmp_path)

        staged = tmp_path / 'internal' / 'httpapi' / 'webassets'
        found = {path.relative_to(staged).as_posix() for path in staged.rglob('*') if path.is_file()}
        assert found == set(kept)
