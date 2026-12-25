"""The Portainer app template stays valid and deploys the homelab Compose file."""

import json
from pathlib import Path
import re

from tests.support import ToolTestCase


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'portainer-template.json'
COMPOSE = ROOT / 'docker-compose.yml'
STACK = ROOT / 'portainer-compose.yml'
RAW_MAIN = 'https://raw.githubusercontent.com/bifrost0x/webssh/main/'
# ${NAME:-default} as written in the Compose file.
INTERPOLATION = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}')


def template():
    # Wrapped as a list, so Portainer and Dockhand can also read the file
    # directly as a template source; the catalog accepts exactly one entry.
    document = json.loads(TEMPLATE.read_text(encoding='utf-8'))
    assert set(document) == {'version', 'templates'} and document['version'] == '3'
    (entry,) = document['templates']
    return entry


class PortainerTemplateTest(ToolTestCase):
    def test_template_is_one_compose_stack_with_the_listed_fields(self):
        entry = template()

        # Type 3 deploys a Compose file, so volumes and settings stay those
        # of the documented installation.
        assert entry['type'] == 3
        assert entry['title'] == 'WebSSH' and entry['name'] == 'webssh'
        assert entry['platform'] == 'linux'
        assert entry['restart_policy'] == 'unless-stopped'
        assert entry['categories'] and all(isinstance(name, str) for name in entry['categories'])
        assert entry['description'].endswith('Source: https://github.com/bifrost0x/webssh')
        for unsupported in ('image', 'ports', 'volumes', 'privileged', 'id'):
            assert unsupported not in entry, unsupported

    def test_repository_points_at_the_stack_file(self):
        repository = template()['repository']

        assert repository == {
            'url': 'https://github.com/bifrost0x/webssh',
            'stackfile': STACK.name,
        }
        assert 'build:' not in STACK.read_text(encoding='utf-8')

    def test_logo_resolves_to_a_tracked_png(self):
        logo = template()['logo']

        assert logo.startswith(RAW_MAIN), logo
        assert (ROOT / logo.removeprefix(RAW_MAIN)).read_bytes()[:8] == b'\x89PNG\r\n\x1a\n'

    def test_every_input_fills_a_compose_variable_with_the_same_default(self):
        defaults = dict(INTERPOLATION.findall(STACK.read_text(encoding='utf-8')))
        inputs = template()['env']

        assert inputs
        for entry in inputs:
            assert set(entry) <= {'name', 'label', 'description', 'default'}, entry
            assert entry['label'].strip()
            # Portainer rejects a list whose defaults are not strings.
            assert isinstance(entry['default'], str)
            assert defaults.get(entry['name']) == entry['default'], entry['name']
            assert not any(word in entry['name'] for word in ('SECRET', 'PASSWORD', 'TOKEN'))

    def test_only_the_stack_file_lets_the_host_port_change(self):
        # A variable in docker-compose.yml could move the port of an
        # installation that already sets it for something else.
        compose = COMPOSE.read_text(encoding='utf-8')
        fixed, chosen = '- "5000:5000"\n', '- "${WEBSSH_PORT:-5000}:5000"\n'

        assert compose.count(fixed) == 1 and 'WEBSSH_PORT' not in compose
        assert STACK.read_text(encoding='utf-8') == compose.replace(fixed, chosen)
        assert 'WEBSSH_PORT' in [entry['name'] for entry in template()['env']]

    def test_note_states_the_security_boundary_and_first_admin(self):
        note = template()['note']

        assert 'SSH gateway' in note
        assert 'Do not publish it to the internet' in note
        assert 'first account created in the browser becomes the administrator' in note
        assert 'https://github.com/bifrost0x/webssh/wiki/Production-Deployment' in note
        # Portainer renders basic HTML only; Markdown would show as text.
        assert '](' not in note and '<script' not in note
