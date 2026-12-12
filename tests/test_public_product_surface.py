"""Public contracts for the GitHub Pages artifact."""

import base64
import hashlib
import importlib.util
import json
from html.parser import HTMLParser
from pathlib import Path
import shutil
from urllib.parse import parse_qs, unquote, urlsplit
from xml.etree import ElementTree

import pytest


ROOT = Path(__file__).resolve().parents[1]
PAGES_WORKFLOW = ROOT / '.github/workflows/graph-pages.yml'
LANDING_PAGE = ROOT / 'site/index.html'


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def links(self):
        return {attrs.get('href') for tag, attrs in self.tags if tag == 'a'}


def packager():
    path = ROOT / 'scripts/prepare_pages.py'
    assert path.is_file(), 'Missing reproducible Pages packager'
    spec = importlib.util.spec_from_file_location('prepare_pages', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def built_site(tmp_path):
    graph = tmp_path / 'graph.html'
    graph.write_text('''<!doctype html><html><head><title>Code graph</title>
<script src="https://unpkg.com/vis-network@9.1.6/standalone/umd/vis-network.min.js" integrity="sha384-Ux6phic9PEHJ38YtrijhkzyJ8yQlH8i/+buBR8s3mAZOJrP1gwyvAcIYl3GWtpX1"></script>
<style>#sidebar { width: 280px; }</style></head><body><div id="graph"></div>
<input type="checkbox" id="select-all-cb" checked onchange="toggleAllCommunities(!this.checked)">
<script>window.graphReady = true;</script></body></html>''', encoding='utf-8')
    output = tmp_path / 'public'
    packager().prepare_pages(ROOT, graph, output)
    return output


def test_pages_workflow_publishes_product_root_and_code_graph_subpath():
    assert 'python scripts/prepare_pages.py' in PAGES_WORKFLOW.read_text(encoding='utf-8')


def test_security_txt_names_the_private_reporting_channels(tmp_path):
    from datetime import datetime, timezone
    graph = tmp_path / 'graph.html'
    graph.write_text('''<!doctype html><html><head><title>Code graph</title>
<script src="https://unpkg.com/vis-network@9.1.6/standalone/umd/vis-network.min.js" integrity="sha384-Ux6phic9PEHJ38YtrijhkzyJ8yQlH8i/+buBR8s3mAZOJrP1gwyvAcIYl3GWtpX1"></script>
</head><body><input type="checkbox" id="select-all-cb" checked></body></html>''', encoding='utf-8')
    output = tmp_path / 'public'
    packager().prepare_pages(ROOT, graph, output, now=datetime(2026, 12, 12, 8, 30, tzinfo=timezone.utc))
    fields = {}
    for line in (output / '.well-known/security.txt').read_text(encoding='utf-8').splitlines():
        name, value = line.split(': ', 1)
        fields.setdefault(name, []).append(value)
    policy = (ROOT / 'SECURITY.md').read_text(encoding='utf-8')
    assert fields['Expires'] == ['2027-11-12T08:30:00Z']
    assert fields['Canonical'] == ['https://getwebssh.com/.well-known/security.txt']
    for contact in fields['Contact']:
        assert contact.removeprefix('mailto:') in policy
    assert fields['Policy'][0].endswith('/SECURITY.md')


def test_pages_upload_keeps_the_well_known_directory():
    workflow = PAGES_WORKFLOW.read_text(encoding='utf-8')
    assert 'include-hidden-files: true' in workflow


def test_packaged_site_preserves_project_and_font_license_notices(built_site):
    for name in ('LICENSE', 'THIRD-PARTY-NOTICES', 'NOTICE'):
        assert (built_site / name).read_bytes() == (ROOT / name).read_bytes()
    assert (built_site / 'assets/material-icons-LICENSE').read_bytes() == (
        ROOT / 'static/vendor/material-icons/LICENSE'
    ).read_bytes()
    for name in ('LICENSE-APACHE-2.0', 'LICENSE-MIT'):
        relative = Path('vendor/vis-network-9.1.6') / name
        assert (built_site / relative).read_bytes() == (ROOT / 'site' / relative).read_bytes()


def test_code_graph_excludes_vendored_runtime_dependencies():
    patterns = set((ROOT / '.graphifyignore').read_text(encoding='utf-8').splitlines())
    assert '/static/vendor/' in patterns
    assert '/site/vendor/' in patterns


def test_product_landing_page_uses_current_connection_terminology():
    text = LANDING_PAGE.read_text(encoding='utf-8')
    for obsolete_label in ('New Connection', 'New SSH Connection', 'Profiles'):
        assert obsolete_label not in text


@pytest.mark.parametrize('page_name', ['index.html', 'features.html', 'demo.html', 'self-hosting.html', 'security.html', 'impressum.html', 'privacy.html', 'code-graph/index.html'])
def test_packaged_pages_have_reachable_legal_links_and_local_assets(built_site, page_name):
    path = built_site / page_name
    page = Page(path.read_text(encoding='utf-8'))
    assert any(link and link.endswith('impressum.html') for link in page.links())
    assert any(link and link.endswith('privacy.html') for link in page.links())
    for tag, attrs in page.tags:
        resource = attrs.get('src')
        if tag == 'link' and attrs.get('rel') == 'stylesheet':
            resource = attrs.get('href')
        if resource:
            assert not resource.startswith(('http:', 'https:', '//', 'data:')), resource
            assert (path.parent / urlsplit(resource).path).is_file(), resource
        if tag == 'a':
            link = attrs.get('href', '')
            if link and not link.startswith(('https:', 'mailto:', '#')):
                target = path.parent / urlsplit(link).path
                assert target.exists(), link
    assert any(attrs.get('name') == 'referrer' and attrs.get('content') == 'no-referrer'
               for tag, attrs in page.tags if tag == 'meta')


def test_packaged_graph_uses_local_vendor_and_restricts_network_access(built_site):
    graph = (built_site / 'code-graph/index.html').read_text(encoding='utf-8')
    assert 'https://unpkg.com/' not in graph
    assert '../vendor/vis-network-9.1.6/vis-network.min.js' in graph
    assert "connect-src 'none'" in graph
    assert "'sha256-" in graph


def test_packager_rejects_unexpected_graph_runtime(built_site, tmp_path):
    graph = tmp_path / 'bad-graph.html'
    graph.write_text('<html><head><script src="https://other.example/script.js"></script></head><body></body></html>', encoding='utf-8')
    with pytest.raises(ValueError, match='vis-network'):
        packager().prepare_pages(ROOT, graph, tmp_path / 'rejected')


def test_packaged_vendor_bytes_match_graph_integrity_on_windows(built_site):
    graph = Page((built_site / 'code-graph/index.html').read_text(encoding='utf-8'))
    script = next(attrs for tag, attrs in graph.tags if tag == 'script' and attrs.get('integrity'))
    runtime = (built_site / 'code-graph' / script['src']).read_bytes()
    digest = base64.b64encode(hashlib.sha384(runtime).digest()).decode('ascii')
    assert script['integrity'] == 'sha384-' + digest


def test_graph_script_hash_uses_html_parser_end_tag_rules(tmp_path):
    body = 'window.graphReady = true;'
    graph = tmp_path / 'graph.html'
    graph.write_text('''<html><head>
<script src="https://unpkg.com/vis-network@9.1.6/standalone/umd/vis-network.min.js"></script>
</head><body><script>''' + body + '</script\t\n bar></body></html>', encoding='utf-8')
    output = tmp_path / 'public'
    packager().prepare_pages(ROOT, graph, output)
    html = (output / 'code-graph/index.html').read_text(encoding='utf-8')
    digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode('ascii')
    assert "'sha256-" + digest + "'" in html


def test_packaged_graph_preserves_select_all_and_mobile_style_override(built_site):
    graph = (built_site / 'code-graph/index.html').read_text(encoding='utf-8')
    assert 'onchange=' not in graph
    assert '<script src="../graph.js" defer></script>' in graph
    assert graph.index('../graph.css') > graph.index('</style>')
    assert 'toggleAllCommunities' in (built_site / 'graph.js').read_text(encoding='utf-8')


def test_published_site_uses_the_fixed_capture_theme_logo_and_accent(built_site):
    # A plain <img> has no theme variables; the app logo would fall back to its sand colors.
    published = (built_site / 'assets/webssh-logo.svg').read_bytes()
    assert published == (ROOT / 'assets/webssh-logo.svg').read_bytes()
    assert b'var(' not in published
    styles = (ROOT / 'site/styles.css').read_text(encoding='utf-8')
    # The captures show the glass theme, so the site takes its accent.
    assert '--accent-primary: #5b9cf6;' in styles
    assert b'#5b9cf6' in published
    for teal in ('#48a3b1', '#62b8c4', '#7cc3cd'):
        assert teal not in styles
        assert teal.encode() not in published


def test_public_site_avoids_tracking_and_browser_storage():
    for path in (ROOT / 'site').glob('*.js'):
        text = path.read_text(encoding='utf-8')
        for forbidden in ('localStorage', 'sessionStorage', 'document.cookie', 'sendBeacon', 'fetch('):
            assert forbidden not in text


def test_site_quickstart_is_the_compose_quickstart_of_readme_and_wiki():
    """One quick start: the site shows the Compose download the README and Wiki use."""
    text = LANDING_PAGE.read_text(encoding='utf-8')
    download = 'curl -O https://raw.githubusercontent.com/bifrost0x/webssh/main/docker-compose.yml'
    assert download in text
    assert 'docker compose up -d' in text
    assert download in (ROOT / 'README.md').read_text(encoding='utf-8')
    assert download in (ROOT / 'docs/wiki/Quick-Start.md').read_text(encoding='utf-8')
    assert 'trusted network' in text
    assert 'saved passwords and automation need HTTPS' in text
    assert 'https://github.com/bifrost0x/webssh/wiki/Quick-Start' in text
    assert 'docker run' not in text
    assert 'mailto:hi@getwebssh.com' in text


def test_site_links_the_published_wiki_not_its_source_files():
    """Wiki pages link each other by name; the source files on GitHub break those links."""
    for path in [*(ROOT / 'site').glob('*.html'), ROOT / 'unraid/webssh.xml', ROOT / 'ca_profile.xml']:
        assert 'blob/main/docs/wiki/' not in path.read_text(encoding='utf-8'), path.name


def test_site_names_every_installation_path():
    for name in ('index.html', 'self-hosting.html'):
        text = (ROOT / 'site' / name).read_text(encoding='utf-8')
        assert 'Unraid' in text and 'LXC' in text, name


def test_structured_data_names_the_go_server(built_site):
    page = (built_site / 'index.html').read_text(encoding='utf-8')
    assert '"programmingLanguage": ["Go", "JavaScript"]' in page or '"programmingLanguage":["Go","JavaScript"]' in page
    assert 'Python' not in page.split('application/ld+json', 1)[1].split('</script>', 1)[0]


def test_privacy_notice_distinguishes_hosting_from_self_hosted_product():
    text = (ROOT / 'site/privacy.html').read_text(encoding='utf-8')
    for required in ('GitHub Pages', 'IP address', 'Infomaniak', 'Article 6', 'Article 21', 'supervisory authority', 'independently hosted WebSSH instances'):
        assert required in text
    assert 'Google Analytics' not in text


def test_all_product_pages_are_english_and_have_one_main_heading(built_site):
    for filename in packager().PUBLIC_PAGES:
        text = (built_site / filename).read_text(encoding='utf-8')
        page = Page(text)
        assert ('html', {'lang': 'en'}) in page.tags
        assert sum(tag == 'h1' for tag, _ in page.tags) == 1
        for german in ('Datenschutz', '>Impressum<', 'Zum Inhalt', 'lang="de"'):
            assert german not in text


def test_search_metadata_matches_canonical_content_and_csp(built_site):
    module = packager()
    for filename in module.PUBLIC_PAGES:
        text = (built_site / filename).read_text(encoding='utf-8')
        metadata = module.SearchMetadata(text)
        page = Page(text)
        meta = {attrs.get('property', attrs.get('name')): attrs.get('content')
                for tag, attrs in page.tags if tag == 'meta'}
        assert meta['og:title'] == meta['twitter:title'] == metadata.titles[0]
        assert meta['og:description'] == meta['twitter:description'] == metadata.descriptions[0]
        assert meta['og:url'] == metadata.canonicals[0]
        assert meta['og:image'] == meta['twitter:image']
        assert (built_site / urlsplit(meta['og:image']).path.lstrip('/')).is_file()
        assert meta['robots'] == 'index, follow, max-image-preview:large'
        assets = module.RuntimeAssets()
        assets.feed(text)
        assets.close()
        assert len(assets.inline_scripts) == 1
        body = assets.inline_scripts[0]
        schema = json.loads(body)
        assert schema['@context'] == 'https://schema.org'
        webpage = next(node for node in schema['@graph'] if node['@type'] == 'WebPage')
        assert webpage['name'] == metadata.titles[0]
        assert webpage['description'] == metadata.descriptions[0]
        assert webpage['url'] == metadata.canonicals[0]
        assert webpage['inLanguage'] == 'en'
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode('ascii')
        assert "'sha256-" + digest + "'" in metadata.policies[0]
        assert 'unsafe-inline' not in metadata.policies[0]
        assert "connect-src 'none'" in metadata.policies[0]
        if filename != 'index.html':
            breadcrumb = next(node for node in schema['@graph'] if node['@type'] == 'BreadcrumbList')
            assert [item['item'] for item in breadcrumb['itemListElement']] == [module.SITE_URL, webpage['url']]
        else:
            software = next(node for node in schema['@graph'] if node['@type'] == 'SoftwareSourceCode')
            assert software['codeRepository'] == 'https://github.com/bifrost0x/webssh'
            assert software['license'].endswith('/LICENSE')
            assert 'aggregateRating' not in body and 'ratingValue' not in body


def test_sitemap_and_robots_include_only_canonical_authored_pages(built_site):
    module = packager()
    sitemap = ElementTree.parse(built_site / 'sitemap.xml')
    urls = [element.text for element in sitemap.findall('.//{http://www.sitemaps.org/schemas/sitemap/0.9}loc')]
    assert set(urls) == {module.SITE_URL + ('' if name == 'index.html' else name) for name in module.PUBLIC_PAGES}
    assert len(urls) == len(set(urls))
    robots = (built_site / 'robots.txt').read_text(encoding='utf-8')
    assert 'Sitemap: https://getwebssh.com/sitemap.xml' in robots
    assert 'User-agent: *\nAllow: /' in robots
    assert 'Disallow:' not in robots
    graph = Page((built_site / 'code-graph/index.html').read_text(encoding='utf-8'))
    assert any(attrs.get('name') == 'robots' and attrs.get('content') == 'noindex, follow'
               for tag, attrs in graph.tags if tag == 'meta')


def test_internal_links_and_fragments_resolve_and_doc_links_exist(built_site):
    for filename in packager().PUBLIC_PAGES:
        path = built_site / filename
        for href in Page(path.read_text(encoding='utf-8')).links():
            parts = urlsplit(href)
            if href.startswith('https://github.com/bifrost0x/webssh/blob/main/'):
                source = href.split('/blob/main/', 1)[1].split('#')[0]
                assert (ROOT / unquote(source)).is_file(), href
            if parts.scheme or parts.netloc:
                continue
            target = path.parent / unquote(parts.path) if parts.path else path
            if target.is_dir():
                target /= 'index.html'
            assert target.is_file(), (filename, href)
            if parts.fragment and target.suffix == '.html':
                ids = {attrs.get('id') for _, attrs in Page(target.read_text(encoding='utf-8')).tags}
                assert unquote(parts.fragment) in ids, (filename, href)


@pytest.mark.parametrize('replacement', [
    ('https://getwebssh.com/features.html', 'https://example.org/features.html'),
    ('<title>', '<title></title><title>'),
    ("script-src 'self';", "script-src 'self' 'unsafe-inline';"),
])
def test_metadata_build_rejects_drifted_page_contracts(tmp_path, replacement):
    output = tmp_path / 'site'
    shutil.copytree(ROOT / 'site', output)
    page = output / 'features.html'
    page.write_text(page.read_text(encoding='utf-8').replace(*replacement), encoding='utf-8')
    with pytest.raises(ValueError, match='metadata|policy'):
        packager().add_search_metadata(output)



def test_demo_video_is_self_hosted_and_has_text_alternatives(built_site):
    html = (built_site / 'demo.html').read_text(encoding='utf-8')
    page = Page(html)
    assert not any(tag in {'iframe', 'noscript'} for tag, _ in page.tags)
    videos = [attrs for tag, attrs in page.tags if tag == 'video']
    assert len(videos) == 1 and videos[0].get('preload') == 'none'
    assert 'controls' in videos[0] and 'autoplay' not in videos[0]
    assert videos[0].get('poster') == 'assets/webssh-commercial-poster.jpg'
    assert [(attrs.get('src'), attrs.get('type')) for tag, attrs in page.tags if tag == 'source'] == [
        ('assets/webssh-commercial.mp4', 'video/mp4')]
    tracks = [attrs for tag, attrs in page.tags if tag == 'track']
    assert len(tracks) == 1
    assert tracks[0].get('kind') == 'captions' and tracks[0].get('srclang') == 'en'
    assert tracks[0].get('src') == 'assets/webssh-commercial.en.vtt'
    for name in ('webssh-commercial.mp4', 'webssh-commercial-poster.jpg', 'webssh-commercial.en.vtt'):
        assert (built_site / 'assets' / name).is_file()
    captions = (built_site / 'assets/webssh-commercial.en.vtt').read_text(encoding='utf-8')
    assert captions.startswith('WEBVTT\n')
    assert '#video-transcript' in page.links()
    assert 'Meet WebSSH.' in html and 'Your shell. Your rules.' in captions
    assert 'example data' in html and 'English narration' in html
    assert 'youtube' not in html.casefold() and 'video.js' not in html
    policy = packager().SearchMetadata(html).policies[0]
    assert 'frame-src' not in policy and "media-src 'self';" in policy
    privacy = (built_site / 'privacy.html').read_text(encoding='utf-8')
    assert 'youtube' not in privacy.casefold() and 'Article 6(1)(a)' not in privacy
    assert 'the demo video and its captions' in privacy
    assert not (built_site / 'video.js').exists()


def test_demo_video_metadata_matches_the_published_media(built_site):
    html = (built_site / 'demo.html').read_text(encoding='utf-8')
    assets = packager().RuntimeAssets()
    assets.feed(html)
    nodes = json.loads(assets.inline_scripts[0])['@graph']
    video = next(node for node in nodes if node['@type'] == 'VideoObject')
    webpage = next(node for node in nodes if node['@type'] == 'WebPage')
    assert webpage['mainEntity'] == {'@id': video['@id']}
    assert video['duration'] == 'PT48S'
    assert video['inLanguage'] == 'en'
    assert video['uploadDate'] == '2026-12-10T00:00:00+01:00'
    assert (video['width'], video['height']) == (1280, 720)
    assert video['contentUrl'] == packager().SITE_URL + 'assets/webssh-commercial.mp4'
    assert (built_site / 'assets/webssh-commercial.mp4').is_file()
    assert video['url'] == packager().SITE_URL + 'demo.html'
    assert 'embedUrl' not in video and 'interactionStatistic' not in video
    for url in video['thumbnailUrl']:
        assert url.startswith(packager().SITE_URL)
        assert (built_site / urlsplit(url).path.lstrip('/')).is_file()
    meta = {attrs.get('property'): attrs.get('content')
            for tag, attrs in Page(html).tags if tag == 'meta'}
    assert meta['og:image'] == video['thumbnailUrl'][0]
    assert meta['og:image:type'] == 'image/jpeg'
    assert (meta['og:image:width'], meta['og:image:height']) == ('1280', '720')


def test_demo_links_bypass_previously_cached_tour(built_site):
    video = (built_site / 'assets/webssh-commercial.mp4').read_bytes()
    thumbnail = (built_site / 'assets/webssh-commercial-poster.jpg').read_bytes()
    revision = hashlib.sha256(video + thumbnail).hexdigest()[:12]
    for name in packager().PUBLIC_PAGES:
        page = Page((built_site / name).read_text(encoding='utf-8'))
        demo_links = [urlsplit(link) for link in page.links() if link and urlsplit(link).path.endswith('demo.html')]
        assert demo_links
        assert all(parse_qs(link.query) == {'v': [revision]} for link in demo_links)
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    page = Page(readme)
    assert packager().SITE_URL + 'demo.html' in page.links()
    assert 'site/demo.html' not in page.links()
    assert 'assets/dashboard.png' in readme
    assert 'assets/webssh-themes.gif' in readme
    assert 'Watch the 60-second' not in readme
    assert 'Music:' not in readme


EXPLAINERS = ('ssh-keys', 'carry-on', 'server-copy', 'night-runs')


def test_published_explainers_admit_only_their_own_script_and_style(built_site):
    """The explainer pages run offline under a hash-pinned policy without eval."""
    import re
    for slug in EXPLAINERS:
        html = (built_site / 'explain' / f'{slug}.html').read_text(encoding='utf-8')
        policy = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html).group(1)
        directives = dict(part.strip().split(' ', 1) for part in policy.split(';'))
        assert directives['default-src'] == "'none'"
        assert directives['connect-src'] == "'none'"
        assert 'unsafe' not in policy
        for tag in ('script', 'style'):
            assert len(re.findall(rf'<{tag}\b', html, re.IGNORECASE)) == 1
            assert html.count(f'<{tag}>') == 1
        scripts = re.findall(r'<script\b[^>]*>([\s\S]*?)</script\b[^>]*>', html, re.IGNORECASE)
        styles = re.findall(r'<style\b[^>]*>([\s\S]*?)</style\b[^>]*>', html, re.IGNORECASE)
        digest = lambda text: base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        assert directives['script-src'] == f"'sha256-{digest(scripts[0])}'"
        assert directives['style-src'] == f"'sha256-{digest(styles[0])}'"
        assert 'new Function' not in html
        assert not re.search(r'(src|href)="https?://', html)
        for forbidden in ('localStorage', 'sessionStorage', 'document.cookie', 'sendBeacon'):
            assert forbidden not in html


def test_readme_and_wiki_link_every_explainer():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    wiki = ''.join(path.read_text(encoding='utf-8') for path in (ROOT / 'docs/wiki').glob('*.md'))
    for slug in EXPLAINERS:
        url = f'https://getwebssh.com/explain/{slug}.html'
        assert url in readme and url in wiki
        assert (ROOT / 'docs/media/explain' / f'{slug}.png').is_file()
        assert (ROOT / 'docs/explain' / slug / 'model.test.mjs').is_file()
