"""Contracts for the repository README, canonical Wiki source, and media."""

import importlib.util
import re
import struct
from pathlib import Path
from urllib.parse import urlsplit
from tests.support import ToolTestCase


ROOT = Path(__file__).resolve().parents[1]
WIKI = ROOT / "docs" / "wiki"

DIAGRAM_NAMES = {
    "system-trust-boundaries",
    "authentication-assurance",
    "session-and-transfer-lifecycle",
    "backup-restore-safety",
    "ssh-keys",
    "carry-on",
    "server-copy",
    "night-runs",
}
DESKTOP_PRODUCT_CAPTURES = {
    "automation.png",
    "hosts.png",
    "dashboard.png",
    "dashboard-customize.png",
    "host-discovery.png",
    "commandlibrary.png",
    "command-set-builder.png",
    "file-edit-review.png",
    "city-map.png",
    "files-hosts.png",
    "workspace-overview.png",
    "multi-session.png",
    "sftp-workspace.png",
    "security-center.png",
    "theme-editor.png",
}
MOBILE_PRODUCT_CAPTURES = {"mobile-workspace.png"}
README = ROOT / "README.md"

WIKI_PAGE_NAMES = {
    "Home.md",
    "Quick-Start.md",
    "Installation-from-Source.md",
    "Docker-and-Docker-Compose.md",
    "Install-on-Unraid.md",
    "Install-in-LXC-Incus-Proxmox.md",
    "Production-Deployment.md",
    "Reverse-Proxy-and-Subfolder-Deployment.md",
    "Upgrading-from-3.3.md",
    "Upgrading-to-3.4.md",
    "3.4-Change-Reference.md",
    "Upgrading-Rollback-and-FAQ.md",
    "Users-and-Account-Management.md",
    "Authentication-Overview.md",
    "GitHub-Authentication.md",
    "LDAP-and-Active-Directory.md",
    "OpenID-Connect.md",
    "Passkeys-and-Recovery-Codes.md",
    "SSH-Connections-and-Host-Keys.md",
    "Profiles-Jump-Hosts-and-Commands.md",
    "Terminal-and-Persistent-tmux-Sessions.md",
    "SFTP-File-Workspace-and-Transfers.md",
    "Local-Directories.md",
    "Tailscale-SSH.md",
    "Overview-and-Dashboard.md",
    "Automation.md",
    "Saved-Passwords.md",
    "Shared-Hosts.md",
    "X-ray-View.md",
    "Herdr-Integration.md",
    "Account-Access-Controls.md",
    "Configuration-Reference.md",
    "Administration-Audit-and-Diagnostics.md",
    "Backup-Restore-and-Secret-Rotation.md",
    "Security-Model-and-Hardening.md",
    "Data-Storage-and-Persistence.md",
    "Architecture-and-Runtime-Lifecycle.md",
    "Health-Checks-and-Troubleshooting.md",
    "Development-and-Testing.md",
    "_Sidebar.md",
    "_Footer.md",
}

# Renamed pages keep a short page under the old name, so external links
# (release notes, forum posts) still arrive; the sidebar does not list them.
REDIRECT_STUBS = {"Upgrading-to-3.4"}

MARKDOWN_LINK = re.compile(r"(?<!!)\[[^]]+\]\(([^)]+)\)")


def extract_markdown_targets(text: str) -> list[str]:
    """Return Markdown link targets without fragment identifiers."""
    return [
        match.group(1).split("#", 1)[0]
        for match in MARKDOWN_LINK.finditer(text)
    ]


def wiki_text(name: str) -> str:
    """Read one canonical Wiki page as UTF-8 text."""
    return (WIKI / name).read_text(encoding="utf-8")


def png_size(path: Path) -> tuple[int, int]:
    """Read the dimensions from a PNG IHDR header."""
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", data[16:24])


def gif_metadata(path: Path) -> tuple[int, int, int, int, bool]:
    """Read GIF canvas size, frame count, duration, and loop marker."""
    data = path.read_bytes()
    assert data[:6] in {b"GIF87a", b"GIF89a"}
    width, height = struct.unpack("<HH", data[6:10])
    delays = []
    # The image follows its control block; the same bytes also occur in image data.
    for match in re.finditer(rb"\x21\xf9\x04.(..).\x00\x2c", data, re.DOTALL):
        delays.append(struct.unpack("<H", match[1])[0] * 10)
    return width, height, len(delays), sum(delays), b"NETSCAPE2.0" in data


def webp_metadata(path: Path) -> tuple[int, int, int, int]:
    """Read canvas size, frame count and duration of an animated WebP."""
    data = path.read_bytes()
    assert data[:4] == b"RIFF" and data[8:16] == b"WEBPVP8X"
    width, height = (int.from_bytes(data[at:at + 3], "little") + 1 for at in (24, 27))
    durations, position = [], 12
    while position < len(data):
        size = int.from_bytes(data[position + 4:position + 8], "little")
        if data[position:position + 4] == b"ANMF":
            durations.append(int.from_bytes(data[position + 20:position + 23], "little"))
        position += 8 + size + size % 2
    return width, height, len(durations), sum(durations)


def _homelab_compose_settings():
    compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
    environment = {}
    volumes = set()
    section = None
    for line in compose.splitlines():
        stripped = line.strip()
        if stripped in ('environment:', 'volumes:') and line.startswith('    ') and not line.startswith('      '):
            section = stripped[:-1]
            continue
        if not line.startswith('      '):
            if stripped and not stripped.startswith('#'):
                section = None
            continue
        match = re.fullmatch(r'- ([A-Z0-9_]+)=(.*)', stripped)
        if section == 'environment' and match and '${' not in match.group(2):
            environment[match.group(1)] = match.group(2)
        elif section == 'volumes' and stripped.startswith('- '):
            volumes.add(stripped[2:])
    return environment, volumes


class DocumentationSurfaceTest(ToolTestCase):
    def test_complete_canonical_wiki_source_is_versioned(self):
        """The pull request carries every published Wiki page for review."""
        assert {path.name for path in WIKI.glob("*.md")} == WIKI_PAGE_NAMES

    def test_sidebar_links_every_public_wiki_page_once(self):
        """The custom sidebar exposes every public page exactly once."""
        sidebar = (WIKI / "_Sidebar.md").read_text(encoding="utf-8")
        targets = [
            target
            for target in extract_markdown_targets(sidebar)
            if not target.startswith("http")
        ]
        expected = {
            path.stem
            for path in WIKI.glob("*.md")
            if not path.name.startswith("_")
        } - REDIRECT_STUBS
        assert set(targets) == expected
        assert len(targets) == len(set(targets))

    def test_local_wiki_links_resolve(self):
        """Every relative Wiki link names a versioned page as the Wiki does.

    The Wiki resolves `Page`; `Page.md` opens the raw file there and
    `../file.md` leaves the Wiki, so both are refused even when the file
    exists in the repository.
    """
        missing = []
        for page in WIKI.glob("*.md"):
            for target in extract_markdown_targets(page.read_text(encoding="utf-8")):
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                if target.endswith(".md") or target.startswith("../"):
                    missing.append(f"{page.name}: {target}")
                    continue
                if not (WIKI / f"{target}.md").is_file():
                    missing.append(f"{page.name}: {target}")
        assert missing == []

    def test_redirect_stubs_point_to_their_successor(self):
        """A renamed page stays short and links the page that replaced it."""
        for name in REDIRECT_STUBS:
            text = (WIKI / f"{name}.md").read_text(encoding="utf-8")
            assert len(text.splitlines()) < 20
            assert "has moved" in text

    def test_wiki_has_no_unresolved_placeholders(self):
        """Public Wiki prose contains no unfinished editorial markers."""
        forbidden = re.compile(r"\b(?:TODO|TBD|FIXME)\b", re.IGNORECASE)
        findings = []
        for page in WIKI.glob("*.md"):
            if forbidden.search(page.read_text(encoding="utf-8")):
                findings.append(page.name)
        assert findings == []

    def test_github_setup_is_actionable_in_admin_and_wiki(self):
        """GitHub setup must name the exact menus and credentials in both places."""
        admin = (ROOT / "internal" / "httpapi" / "pages" / "admin.gohtml").read_text(encoding="utf-8")
        guide = wiki_text("GitHub-Authentication.md")

        for phrase in (
            "Developer settings",
            "New GitHub App",
            "Homepage URL",
            "Callback URL",
            "Generate a new client secret",
            "Client ID",
            "App ID",
            "Members: read",
            "Install App",
            "WebSSH does not need",
        ):
            assert phrase in admin
            assert phrase in guide

        assert "https://github.com/settings/apps/new" in admin
        assert "https://github.com/settings/apps/new" in guide
        assert "https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app" in admin
        assert "https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app" in guide

    def test_theme_tour_moves_and_stays_small(self):
        """The theme tour shows the scenes in motion and respects reduced motion."""
        path = ROOT / "assets" / "webssh-themes.webp"
        width, height, frames, duration = webp_metadata(path)
        assert (width, height) == (1280, 720)
        assert frames >= 13 * 10
        assert 13 * 1500 <= duration <= 13 * 3000
        assert path.stat().st_size < 3 * 1024 * 1024
        for page in ("README.md", "site/demo.html"):
            text = (ROOT / page).read_text(encoding="utf-8")
            assert "(prefers-reduced-motion: reduce)" in text
            assert "assets/webssh-themes.webp" in text

    def test_diagram_sources_and_wiki_exports_exist_at_readable_size(self):
        """Every Wiki diagram keeps its source and a readable raster export."""
        directory = ROOT / "docs" / "media" / "diagrams"
        for name in DIAGRAM_NAMES:
            html = directory / f"{name}.html"
            png = directory / f"{name}.png"
            assert html.is_file() and "<svg" in html.read_text(encoding="utf-8")
            assert png_size(png) == (2880, 1800)
        assert not list(directory.glob("*.svg"))

    def test_transfer_diagram_distinguishes_browser_and_background_paths(self):
        """Only browser body transfers use the single-use HTTP-token path."""
        source = (
            ROOT
            / "docs"
            / "media"
            / "diagrams"
            / "session-and-transfer-lifecycle.html"
        ).read_text(encoding="utf-8")
        for phrase in (
            "Browser uploads/downloads",
            "server-to-server copies",
            "Single-use HTTP token",
            "no browser HTTP token",
            "Bounded cancellable job",
        ):
            assert phrase in source

    def test_backup_diagram_keeps_online_backup_out_of_maintenance_mode(self):
        """Online backup uses a snapshot barrier; maintenance belongs to restore."""
        source = (
            ROOT
            / "docs"
            / "media"
            / "diagrams"
            / "backup-restore-safety.html"
        ).read_text(encoding="utf-8")
        backup_nodes = source.split("<!-- Backup nodes -->", 1)[1].split(
            "<!-- Restore nodes -->", 1
        )[0]
        restore_nodes = source.split("<!-- Restore nodes -->", 1)[1]
        assert "Snapshot barrier" in backup_nodes
        assert "service stays online" in backup_nodes
        assert "passwords / keys omitted" in backup_nodes
        assert "Maintenance mode" not in backup_nodes
        assert "maintenance mode" in restore_nodes

    def test_current_product_captures_exist_at_readable_size(self):
        """README screenshots are current, legible, and consistently exported."""
        assets = ROOT / "assets"
        for name in DESKTOP_PRODUCT_CAPTURES:
            assert png_size(assets / name) == (2560, 1440)
        for name in MOBILE_PRODUCT_CAPTURES:
            assert png_size(assets / name) == (1080, 1920)

    def test_product_tours_are_readable_looping_animations(self):
        """README tours are high-resolution, multi-frame, and long enough to read."""
        expectations = {
            "file-editing.gif": 12_000,
            "command-sets.gif": 12_000,
        }
        for name, minimum_duration in expectations.items():
            width, height, frames, duration, loops = gif_metadata(ROOT / "assets" / name)
            assert (width, height) == (1280, 720)
            assert frames >= 25
            assert duration >= minimum_duration
            assert loops
        assert "assets/command-sets.gif?raw=true" in wiki_text(
            "Profiles-Jump-Hosts-and-Commands.md"
        )

    def test_readme_is_a_compact_project_entry_point(self):
        """The repository landing page stays concise enough to scan on GitHub."""
        lines = README.read_text(encoding="utf-8").splitlines()
        assert 120 <= len(lines) <= 280

    def test_readme_has_the_approved_information_architecture(self):
        """The README routes readers through product, setup, safety, and docs."""
        readme = README.read_text(encoding="utf-8")
        for heading in (
            "## Why WebSSH",
            "## Features",
            "## Screenshots",
            "## Quick Start",
            "## Security Boundary",
            "## Documentation",
            "## Contributing and Support",
        ):
            assert heading in readme

    def test_readme_uses_the_new_product_media(self):
        """The README shows a few current captures; the product site has the rest."""
        readme = README.read_text(encoding="utf-8")
        images = re.findall(r'<img src="assets/([^"]+)"', readme)
        stills = [name for name in images if name.endswith(".png")]
        assert 3 <= len(stills) <= 5
        for name in (
            "workspace-overview.png",
            "sftp-workspace.png",
            "mobile-workspace.png",
        ):
            assert f"assets/{name}" in readme

    def test_readme_starts_with_the_quick_start(self):
        """Readers reach the install commands before features and screenshots."""
        readme = README.read_text(encoding="utf-8")
        quick_start = readme.index("## Quick Start")
        assert quick_start < readme.index("## Why WebSSH") < readme.index("## Screenshots")
        section = readme[quick_start:readme.index("## Why WebSSH")]
        for path in ("docker compose up -d", "Install-on-Unraid", "Install-in-LXC-Incus-Proxmox", "need HTTPS"):
            assert path in section
        assert "gh attestation" not in section
        assert "## Upgrading" not in readme

    def test_readme_keeps_the_badges_short(self):
        """A handful of badges for users."""
        readme = README.read_text(encoding="utf-8")
        badges = readme[:readme.index("## Quick Start")].count("<img src=\"https://")
        assert badges <= 7
        assert "Code--Map" not in readme

    def test_readme_routes_long_form_runbooks_to_the_published_wiki(self):
        """Readers use the live Wiki while its canonical source remains reviewable."""
        readme = README.read_text(encoding="utf-8")
        for removed_heading in (
            "### Environment Variables",
            "### Reverse Proxy Setup",
            "### CLI Backup, Restore, and Secret Rotation",
            "### Project Structure",
        ):
            assert removed_heading not in readme
        live_wiki = "https://github.com/bifrost0x/webssh/wiki"
        assert f"[WebSSH Wiki]({live_wiki})" in readme
        assert "[versioned source](docs/wiki/Home.md)" in readme
        for guide in (
            "Quick-Start.md",
            "Production-Deployment.md",
            "Security-Model-and-Hardening.md",
            "Configuration-Reference.md",
            "Development-and-Testing.md",
        ):
            assert f"{live_wiki}/{guide.removesuffix('.md')}" in readme

    def test_current_diagrams_are_embedded_on_the_relevant_wiki_pages(self):
        """Each diagram is discoverable from the Wiki topic it explains."""
        placements = {
            "system-trust-boundaries.png": (
                "Home.md",
                "Architecture-and-Runtime-Lifecycle.md",
            ),
            "authentication-assurance.png": ("Authentication-Overview.md",),
            "session-and-transfer-lifecycle.png": (
                "Terminal-and-Persistent-tmux-Sessions.md",
                "SFTP-File-Workspace-and-Transfers.md",
            ),
            "backup-restore-safety.png": (
                "Backup-Restore-and-Secret-Rotation.md",
            ),
            "ssh-keys.png": ("Security-Model-and-Hardening.md",),
            "carry-on.png": ("Terminal-and-Persistent-tmux-Sessions.md",),
            "server-copy.png": ("SFTP-File-Workspace-and-Transfers.md",),
            "night-runs.png": ("Automation.md",),
        }
        for image, pages in placements.items():
            for page in pages:
                assert f"docs/media/diagrams/{image}?raw=true" in wiki_text(page)

    def test_current_workspace_and_session_flows_are_documented(self):
        """The Wiki covers the current focused and capability-aware workspace."""
        terminal = wiki_text("Terminal-and-Persistent-tmux-Sessions.md")
        for phrase in (
            "focused session workspace",
            "capability",
            "persistent tmux",
            "sudo",
            "manual reconnect",
            "Files",
        ):
            assert phrase.lower() in terminal.lower()

    def test_file_workspace_documents_secure_opt_in_smb_boundary(self):
        """The public docs state every non-optional SMB security boundary."""
        sftp = wiki_text("SFTP-File-Workspace-and-Transfers.md")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in ("source", "independent", "server-to-server", "transfer queue"):
            assert phrase.lower() in sftp.lower()
        assert "SMB_ENABLED=false" in readme
        assert "SMB_ALLOWED_TARGETS" in readme
        for text in (sftp,):
            for phrase in (
                "SMB_ENABLED=false",
                "SMB_ALLOWED_TARGETS",
                "SMB 3.1.1",
                "TCP 445",
                "signing",
                "encryption",
                "NTLM",
                "manually entered passwords are transient",
            "Optional saved passwords are encrypted",
                "guest",
                "DFS",
                "Kerberos",
                "automatic reconnect",
                "browser",
                "WebSSH process",
                "file contents",
            ):
                assert phrase.lower() in text.lower()
            assert "Coming soon" not in text

    def test_current_authentication_assurance_is_documented(self):
        """The identity guide describes current MFA and Admin step-up contracts."""
        auth = wiki_text("Authentication-Overview.md")
        for phrase in (
            "authentication assurance",
            "authenticator app",
            "action-bound",
            "administrator step-up",
            "OIDC",
            "LDAP",
            "passkey",
        ):
            assert phrase.lower() in auth.lower()

    def test_ldap_provisioning_contract_is_documented(self):
        """The Wiki distinguishes safe default linking from explicit provisioning."""
        ldap = wiki_text("LDAP-and-Active-Directory.md")
        assert "LDAP_AUTO_PROVISION=false" in ldap
        assert "LDAP_AUTO_PROVISION=true" in ldap
        assert "non-admin" in ldap
        assert "never claims an existing local username" in ldap

    def test_recovery_codes_are_not_documented_as_generic_password_bypass(self):
        """Recovery codes retain their implemented second-factor-only boundary."""
        recovery = wiki_text("Passkeys-and-Recovery-Codes.md")
        assert "second-factor recovery" in recovery.lower()
        assert "alternative password" not in recovery.lower()

    def test_current_runtime_and_proxy_contracts_are_documented(self):
        """The operator guide covers the single-process runtime and all supported proxies."""
        architecture = wiki_text("Architecture-and-Runtime-Lifecycle.md")
        proxy = wiki_text("Reverse-Proxy-and-Subfolder-Deployment.md")
        for phrase in (
            "exactly one WebSSH server",
            "go/webssh.lock",
            "MAX_SOCKET_CONNECTIONS",
            "RUNTIME_SHUTDOWN_GRACE_SECONDS",
            "<root>/ws",
        ):
            assert phrase.lower() in architecture.lower()
        assert "/ws" in proxy and "Origin" in proxy and "TRUSTED_PROXY_CIDRS" in proxy
        for proxy_name in ("Nginx", "Traefik", "Caddy", "Apache"):
            assert proxy_name in proxy

    def test_go_toolchain_is_documented_through_go_mod(self):
        """The docs point at go.mod for the Go version instead of repeating it."""
        go_version = re.search(
            r"^go (\d+\.\d+(?:\.\d+)?)$",
            (ROOT / "go.mod").read_text(encoding="utf-8"),
            re.MULTILINE,
        ).group(1)
        readme = README.read_text(encoding="utf-8")
        assert "img.shields.io/github/go-mod/go-version/bifrost0x/webssh" in readme
        for path in (
            README,
            ROOT / "CONTRIBUTING.md",
            WIKI / "Development-and-Testing.md",
            WIKI / "Installation-from-Source.md",
        ):
            text = path.read_text(encoding="utf-8")
            assert "go.mod" in text, path.name
            assert go_version not in text, path.name

    def test_ldap_documentation_selects_overlay_for_every_helper_command(self):
        documentation = (WIKI / 'LDAP-and-Active-Directory.md').read_text(
            encoding='utf-8',
        )
        normalized = ' '.join(
            documentation.replace('\\\n', ' ').replace('`\n', ' ').split()
        )
        helper = '--profile ldap-tools run'
        commands = normalized.split(helper)[:-1]

        assert commands
        assert all(
            command.endswith('-f docker-compose.yml -f docker-compose.ldap.yml ')
            for command in commands
        )
        assert (
            '-f docker-compose.yml -f docker-compose.ldap.yml '
            '-f docker-compose.production.yml up -d'
        ) in normalized

    def test_wiki_documents_complete_ldap_compose_quickstart(self):
        documentation = (WIKI / 'LDAP-and-Active-Directory.md').read_text(encoding='utf-8')
        normalized = ' '.join(documentation.replace('\\\n', '').split())
        documented_urls = {
            (parsed.scheme, parsed.hostname, parsed.port)
            for value in re.findall(
                r'`(ldaps?://[^`:/\s]+:\d+)`', documentation
            )
            if (parsed := urlsplit(value)).hostname
        }

        assert '# LDAP and Active Directory' in documentation
        assert ('ldap', 'ldap.example.com', 389) in documented_urls
        assert 'mandatory StartTLS' in documentation
        assert ('ldaps', 'ldap.example.com', 636) in documented_urls
        assert (
            '-f docker-compose.yml -f docker-compose.ldap.yml '
            '--profile ldap-tools run --rm ldap-tools set-password'
        ) in normalized
        assert (
            '-f docker-compose.yml -f docker-compose.ldap.yml up -d'
        ) in normalized
        assert (
            '-f docker-compose.yml -f docker-compose.ldap.yml '
            '-f docker-compose.production.yml up -d'
        ) in normalized
        assert (
            'docker compose -f docker-compose.yml '
            'up -d --force-recreate'
        ) in normalized
        assert (
            'docker compose -f docker-compose.yml '
            '-f docker-compose.production.yml '
            'up -d --force-recreate'
        ) in normalized

    def test_wiki_documents_command_set_lifecycle_and_upgrade_behavior(self):
        documentation = ' '.join(
            wiki_text('Profiles-Jump-Hosts-and-Commands.md').split()
        )

        for phrase in (
            'Run after',
            'exact',
            'Free text',
            'Command Sets',
            'Save as library command',
            'maximum 4096 characters',
            'persistent tmux session does not run them again',
            'free-text startup commands from earlier releases keep working',
            'cannot be deleted while a profile references it',
            'Run commands with sudo',
            'opt-in for new command sets',
            'Existing command sets',
            'legacy conversion keep their saved',
            'does not store or answer a sudo password',
            'created, inspected, updated, or deleted without opening an SSH',
            'joined with `&&`',
            'inside a free-text step remain unchanged',
            'original startup commands stay stored as a fallback',
        ):
            assert phrase in documentation

    def test_readme_exposes_the_public_product_entry_points(self):
        """Users can reach the package and the product site."""
        readme = README.read_text(encoding="utf-8")
        for public_url in (
            "https://github.com/bifrost0x/webssh/pkgs/container/webssh",
            "https://getwebssh.com/",
        ):
            assert public_url in readme

    def test_public_surfaces_use_the_large_real_session_workspace_capture(self):
        """The new workspace is shown with a desktop-sized product capture."""
        assert "assets/workspace-overview.png" in README.read_text(encoding="utf-8")
        assert "assets/session-workspace.png" in (ROOT / "site" / "index.html").read_text(encoding="utf-8")

        for image in ((ROOT / "assets" / "workspace-overview.png"), (ROOT / "assets" / "session-workspace.png")):
            png = image.read_bytes()
            assert png[:8] == b"\x89PNG\r\n\x1a\n"
            assert int.from_bytes(png[16:20], "big") >= 1920
            assert int.from_bytes(png[20:24], "big") >= 1080

    def test_readme_keeps_current_session_diagnostics_public(self):
        """Monitoring, diagnostics, and safe service actions stay discoverable."""
        readme = README.read_text(encoding="utf-8")
        for feature in (
            "Active Session Monitoring",
            "Expanded Diagnostics",
            "Clipboard-Only Service Actions",
        ):
            assert feature in readme

        assert "Session-aware Files, Commands, Diagnostics, and Notes contexts" in readme

    def test_docker_exec_cli_examples_use_the_program_of_the_image(self):
        """The image has no shell; exec examples call /app/webssh, which loads the persisted secret."""
        wiki = ROOT / 'docs' / 'wiki'
        documentation = '\n'.join(
            (wiki / name).read_text(encoding='utf-8')
            for name in (
                'Quick-Start.md',
                'Production-Deployment.md',
                'Users-and-Account-Management.md',
            )
        )
        blocks = re.findall(r'```bash\n(.*?)```', documentation, re.DOTALL)
        commands = [block for block in blocks if 'exec webssh' in block]

        assert commands
        assert all('/app/webssh ' in command for command in commands)
        assert not any('flask' in command for command in commands)

    def test_production_compose_override_documents_its_minimum_version(self):
        overlay = (ROOT / 'docker-compose.production.yml').read_text(
            encoding='utf-8'
        )
        if '!override' not in overlay:
            return

        production_quickstart = (
            ROOT / 'docs' / 'wiki' / 'Production-Deployment.md'
        ).read_text(encoding='utf-8')

        assert '2.24.4' in production_quickstart
        assert re.search(
            r'(?:requires|minimum).{0,80}Docker Compose.{0,40}2\.24\.4'
            r'|Docker Compose.{0,40}2\.24\.4.{0,40}(?:or newer|minimum)',
            production_quickstart,
            re.IGNORECASE | re.DOTALL,
        )

    def test_wiki_describes_current_transfer_and_log_rotation_contracts(self):
        wiki = ROOT / 'docs' / 'wiki'
        transfers = (
            wiki / 'SFTP-File-Workspace-and-Transfers.md'
        ).read_text(encoding='utf-8')
        audit = (
            wiki / 'Administration-Audit-and-Diagnostics.md'
        ).read_text(encoding='utf-8')

        assert '`/api/upload`' not in transfers
        assert '/api/transfers/<token>/upload' in transfers
        assert '/api/transfers/<token>/download' in transfers
        assert 'AUDIT_LOG_MAX_BYTES' in audit
        assert 'AUDIT_LOG_BACKUP_COUNT' in audit
        assert 'does not rotate them itself' not in audit

    def test_quick_start_docker_run_matches_the_homelab_compose_file(self):
        """Option 2 must work from another device on the LAN, like the Compose file."""
        quick_start = (WIKI / 'Quick-Start.md').read_text(encoding='utf-8')
        command = re.search(r'```bash\n(docker run -d .*?)```', quick_start, re.DOTALL).group(1)
        environment = dict(re.findall(r"-e ([A-Z0-9_]+)='?([^'\s]*)'?", command))
        volumes = set(re.findall(r'-v (\S+)', command))
        compose_environment, compose_volumes = _homelab_compose_settings()

        assert compose_environment['SESSION_COOKIE_SECURE'] == 'false'
        assert compose_environment['CORS_ORIGINS'] == '*'
        assert environment == compose_environment
        assert volumes == compose_volumes

    def test_development_start_instructions_use_the_go_program_in_debug_mode(self):
        """Both start guides run `webssh serve` with development defaults."""
        for name in ('Development-and-Testing.md', 'Installation-from-Source.md'):
            page = (WIKI / name).read_text(encoding='utf-8')
            blocks = re.findall(r'```(?:bash|powershell)\n(.*?)```', page, re.DOTALL)
            starts = [
                block for block in blocks
                if re.search(r'(?m)^[./\w-]*webssh serve\b', block)
                and 'DEPLOYMENT_PROFILE=production' not in block
            ]
            assert starts, name
            for block in starts:
                assert re.search(r"DEBUG ?= ?'?True", block), (name, block)
        development = (WIKI / 'Development-and-Testing.md').read_text(encoding='utf-8')
        assert 'start.py' not in development

    def test_published_wiki_pages_render_completely(self):
        """Runs for documentation-only changes too: these pages are built from docs/wiki."""
        spec = importlib.util.spec_from_file_location('prepare_pages', ROOT / 'scripts/prepare_pages.py')
        packager = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packager)
        output = self.tmp_path() / 'public'
        packager.prepare_pages(ROOT, output)
        for name, (filename, _, _) in packager.WIKI_PAGES.items():
            with self.subTest(page=name):
                html = (output / filename).read_text(encoding='utf-8')
                source = (WIKI / f'{name}.md').read_text(encoding='utf-8')
                main = html.split('<main ', 1)[1].split('</main>', 1)[0]
                prose = re.sub(r'(?s)<(pre|code)\b.*?</\1>', '', main)
                assert not re.search(r'`|\*\*|\]\(|(?m:^\s*(#|- |\|))', prose)
                assert main.count('<pre ') == len(re.findall(r'(?m)^```', source)) / 2
                assert main.count('<li>') == len(re.findall(r'(?m)^ *(?:- |\d+\. )', re.sub(
                    r'(?ms)^```.*?^```$', '', source)))
                ids = re.findall(r' id="([^"]+)"', html)
                assert len(ids) == len(set(ids))
                for target, fragment in re.findall(r'href="([\w-]*(?:\.html)?)#([^"]+)"', main):
                    linked = (output / target).read_text(encoding='utf-8') if target else html
                    assert f' id="{fragment}"' in linked, (target, fragment)

    def test_wiki_renderer_escapes_text_and_rejects_what_it_cannot_render(self):
        spec = importlib.util.spec_from_file_location('prepare_pages', ROOT / 'scripts/prepare_pages.py')
        packager = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packager)
        renderer = packager.WikiRenderer(ROOT, self.tmp_path())
        assert renderer.blocks(['a < b & `<ROOT>/ws`, see [**x**](Saved-Passwords#y)']) == [
            '<p>a &lt; b &amp; <code>&lt;ROOT&gt;/ws</code>, see '
            f'<a href="{packager.WIKI_URL}Saved-Passwords#y"><strong>x</strong></a></p>']
        assert renderer.blocks(['- one', '  more', '', '  second', '- two']) == [
            '<ul><li><p>one\nmore</p><p>second</p></li><li>two</li></ul>']
        for unsupported in ('> quote', '<div>', '    indented', '[x](No-Such-Page)', '![x](https://example.org/a.png)'):
            with self.subTest(markdown=unsupported), self.assertRaises(ValueError):
                renderer.blocks([unsupported])
