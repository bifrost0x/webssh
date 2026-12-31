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
from tests.support import ToolTestCase



ROOT = Path(__file__).resolve().parents[1]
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


class InlineScripts(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.bodies = []
        self._open = False
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag == 'script' and 'src' not in dict(attrs):
            self._open = True
            self.bodies.append('')

    def handle_data(self, data):
        if self._open:
            self.bodies[-1] += data

    def handle_endtag(self, tag):
        if tag == 'script':
            self._open = False


def inline_scripts(html):
    return InlineScripts(html).bodies


def packager():
    path = ROOT / 'scripts/prepare_pages.py'
    assert path.is_file(), 'Missing reproducible Pages packager'
    spec = importlib.util.spec_from_file_location('prepare_pages', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_site(tmp_path):
    output = tmp_path / 'public'
    packager().prepare_pages(ROOT, output)
    return output


QUESTION_DIAGRAMS = ('ssh-keys', 'carry-on', 'server-copy', 'night-runs')


class PublicProductSurfaceTest(ToolTestCase):
    def test_security_txt_names_the_private_reporting_channels(self):
        tmp_path = self.tmp_path()
        from datetime import datetime, timezone
        output = tmp_path / 'public'
        packager().prepare_pages(ROOT, output, now=datetime(2026, 12, 12, 8, 30, tzinfo=timezone.utc))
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

    def test_packaged_site_preserves_project_and_font_license_notices(self):
        built_site = build_site(self.tmp_path())
        for name in ('LICENSE', 'THIRD-PARTY-NOTICES', 'NOTICE'):
            assert (built_site / name).read_bytes() == (ROOT / name).read_bytes()
        assert (built_site / 'assets/material-icons-LICENSE').read_bytes() == (
            ROOT / 'static/vendor/material-icons/LICENSE'
        ).read_bytes()

    def test_product_landing_page_uses_current_connection_terminology(self):
        text = LANDING_PAGE.read_text(encoding='utf-8')
        for obsolete_label in ('New Connection', 'New SSH Connection', 'Profiles'):
            assert obsolete_label not in text

    def test_packaged_pages_have_reachable_legal_links_and_local_assets(self):
        for page_name in packager().PUBLIC_PAGES:
            with self.subTest(page_name=page_name):
                built_site = build_site(self.tmp_path())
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

    def test_published_site_uses_the_fixed_capture_theme_logo_and_accent(self):
        built_site = build_site(self.tmp_path())
        # A plain <img> has no theme variables; the app logo would fall back to its sand colors.
        published = (built_site / 'assets/webssh-logo.svg').read_bytes()
        assert published == (ROOT / 'assets/webssh-logo.svg').read_bytes()
        assert b'var(' not in published
        styles = (ROOT / 'site/styles.css').read_text(encoding='utf-8')
        # The captures show the Volt Mesh theme, so the site takes its accent.
        assert '--accent-primary: #c6ff3d;' in styles
        assert b'#c6ff3d' in published
        for previous in ('#48a3b1', '#62b8c4', '#7cc3cd', '#5b9cf6', '#8dbcfb'):
            assert previous not in styles
            assert previous.encode() not in published

    def test_public_site_avoids_tracking_and_browser_storage(self):
        for path in (ROOT / 'site').glob('*.js'):
            text = path.read_text(encoding='utf-8')
            for forbidden in ('localStorage', 'sessionStorage', 'document.cookie', 'sendBeacon', 'fetch('):
                assert forbidden not in text

    def test_site_quickstart_is_the_compose_quickstart_of_readme_and_wiki(self):
        """One quick start: the site shows the Compose download the README and Wiki use."""
        text = LANDING_PAGE.read_text(encoding='utf-8')
        download = 'curl -O https://raw.githubusercontent.com/bifrost0x/webssh/main/docker-compose.yml'
        assert download in text
        assert 'docker compose up -d' in text
        assert download in (ROOT / 'README.md').read_text(encoding='utf-8')
        assert download in (ROOT / 'docs/wiki/Quick-Start.md').read_text(encoding='utf-8')
        assert 'trusted network' in text
        assert 'saved passwords and automation need HTTPS' in text
        assert 'href="quick-start.html"' in text
        assert 'docker run' not in text
        assert 'mailto:hi@getwebssh.com' in text

    def test_site_links_the_published_wiki_not_its_source_files(self):
        """Wiki pages link each other by name; the source files on GitHub break those links."""
        for path in [*(ROOT / 'site').glob('*.html'), ROOT / 'unraid/webssh.xml', ROOT / 'ca_profile.xml']:
            assert 'blob/main/docs/wiki/' not in path.read_text(encoding='utf-8'), path.name

    def test_site_names_every_installation_path(self):
        for name in ('index.html', 'self-hosting.html'):
            text = (ROOT / 'site' / name).read_text(encoding='utf-8')
            assert 'Unraid' in text and 'LXC' in text, name

    def test_structured_data_names_the_go_server(self):
        built_site = build_site(self.tmp_path())
        page = (built_site / 'index.html').read_text(encoding='utf-8')
        assert '"programmingLanguage": ["Go", "JavaScript"]' in page or '"programmingLanguage":["Go","JavaScript"]' in page
        assert 'Python' not in page.split('application/ld+json', 1)[1].split('</script>', 1)[0]

    def test_privacy_notice_distinguishes_hosting_from_self_hosted_product(self):
        text = (ROOT / 'site/privacy.html').read_text(encoding='utf-8')
        for required in ('GitHub Pages', 'IP address', 'Infomaniak', 'Article 6', 'Article 21', 'supervisory authority', 'independently hosted WebSSH instances'):
            assert required in text
        assert 'Google Analytics' not in text

    def test_all_product_pages_are_english_and_have_one_main_heading(self):
        built_site = build_site(self.tmp_path())
        for filename in packager().PUBLIC_PAGES:
            text = (built_site / filename).read_text(encoding='utf-8')
            page = Page(text)
            assert ('html', {'lang': 'en'}) in page.tags
            assert sum(tag == 'h1' for tag, _ in page.tags) == 1
            for german in ('Datenschutz', '>Impressum<', 'Zum Inhalt', 'lang="de"'):
                assert german not in text

    def test_search_metadata_matches_canonical_content_and_csp(self):
        built_site = build_site(self.tmp_path())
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
            scripts = inline_scripts(text)
            assert len(scripts) == 1
            body = scripts[0]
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

    def test_sitemap_and_robots_include_only_canonical_authored_pages(self):
        built_site = build_site(self.tmp_path())
        module = packager()
        sitemap = ElementTree.parse(built_site / 'sitemap.xml')
        urls = [element.text for element in sitemap.findall('.//{http://www.sitemaps.org/schemas/sitemap/0.9}loc')]
        assert set(urls) == {module.SITE_URL + ('' if name == 'index.html' else name) for name in module.PUBLIC_PAGES}
        assert len(urls) == len(set(urls))
        robots = (built_site / 'robots.txt').read_text(encoding='utf-8')
        assert 'Sitemap: https://getwebssh.com/sitemap.xml' in robots
        assert 'User-agent: *\nAllow: /' in robots
        assert 'Disallow:' not in robots

    def test_internal_links_and_fragments_resolve_and_doc_links_exist(self):
        built_site = build_site(self.tmp_path())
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

    def test_metadata_build_rejects_drifted_page_contracts(self):
        for replacement in [
            ('https://getwebssh.com/features.html', 'https://example.org/features.html'),
            ('<title>', '<title></title><title>'),
            ("script-src 'self';", "script-src 'self' 'unsafe-inline';"),
        ]:
            with self.subTest(replacement=replacement):
                tmp_path = self.tmp_path()
                output = tmp_path / 'site'
                shutil.copytree(ROOT / 'site', output)
                packager().add_wiki_pages(ROOT, output)
                page = output / 'features.html'
                page.write_text(page.read_text(encoding='utf-8').replace(*replacement), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'metadata|policy'):
                    packager().add_search_metadata(output)

    def test_demo_video_is_self_hosted_and_has_text_alternatives(self):
        built_site = build_site(self.tmp_path())
        html = (built_site / 'demo.html').read_text(encoding='utf-8')
        page = Page(html)
        assert not any(tag in {'iframe', 'noscript'} for tag, _ in page.tags)
        videos = [attrs for tag, attrs in page.tags if tag == 'video']
        assert len(videos) == 1 and videos[0].get('preload') == 'none'
        assert 'controls' in videos[0] and 'autoplay' not in videos[0]
        assert videos[0].get('poster') == 'assets/webssh-juno-poster.jpg'
        assert [(attrs.get('src'), attrs.get('type')) for tag, attrs in page.tags
                if tag == 'source' and 'src' in attrs] == [
            ('assets/webssh-juno.mp4', 'video/mp4')]
        tracks = [attrs for tag, attrs in page.tags if tag == 'track']
        assert len(tracks) == 1
        assert tracks[0].get('kind') == 'captions' and tracks[0].get('srclang') == 'en'
        assert tracks[0].get('src') == 'assets/webssh-juno.en.vtt'
        for name in ('webssh-juno.mp4', 'webssh-juno-poster.jpg', 'webssh-juno.en.vtt'):
            assert (built_site / 'assets' / name).is_file()
        captions = (built_site / 'assets/webssh-juno.en.vtt').read_text(encoding='utf-8')
        assert captions.startswith('WEBVTT\n')
        assert '#video-transcript' in page.links()
        assert 'WebSSH draws your servers as a little city.' in html and 'See you in the next one. Bye!' in captions
        assert 'computer-generated' in html
        assert 'example data' in html and 'English narration' in html
        assert 'video.js' not in html
        youtube = [link for link in page.links() if link and 'youtube' in link.casefold()]
        assert youtube == ['https://www.youtube.com/watch?v=MB4xTWgvuNY']
        policy = packager().SearchMetadata(html).policies[0]
        assert 'frame-src' not in policy and "media-src 'self';" in policy and 'youtube' not in policy.casefold()
        privacy = (built_site / 'privacy.html').read_text(encoding='utf-8')
        assert 'youtube' not in privacy.casefold() and 'Article 6(1)(a)' not in privacy
        assert 'the demo video and its captions' in privacy
        assert not (built_site / 'video.js').exists()

    def test_demo_video_metadata_matches_the_published_media(self):
        built_site = build_site(self.tmp_path())
        html = (built_site / 'demo.html').read_text(encoding='utf-8')
        nodes = json.loads(inline_scripts(html)[0])['@graph']
        video = next(node for node in nodes if node['@type'] == 'VideoObject')
        webpage = next(node for node in nodes if node['@type'] == 'WebPage')
        assert webpage['mainEntity'] == {'@id': video['@id']}
        assert video['duration'] == 'PT2M48S'
        assert video['inLanguage'] == 'en'
        assert video['uploadDate'] == '2026-12-23T00:00:00+01:00'
        assert (video['width'], video['height']) == (1920, 1080)
        assert video['contentUrl'] == packager().SITE_URL + 'assets/webssh-juno.mp4'
        assert (built_site / 'assets/webssh-juno.mp4').is_file()
        assert video['url'] == packager().SITE_URL + 'demo.html'
        assert 'embedUrl' not in video and 'interactionStatistic' not in video
        for url in video['thumbnailUrl']:
            assert url.startswith(packager().SITE_URL)
            assert (built_site / urlsplit(url).path.lstrip('/')).is_file()
        meta = {attrs.get('property'): attrs.get('content')
                for tag, attrs in Page(html).tags if tag == 'meta'}
        assert meta['og:image'] == video['thumbnailUrl'][0]
        assert meta['og:image:type'] == 'image/jpeg'
        assert (meta['og:image:width'], meta['og:image:height']) == ('1920', '1080')

    def test_demo_links_bypass_previously_cached_tour(self):
        built_site = build_site(self.tmp_path())
        video = (built_site / 'assets/webssh-juno.mp4').read_bytes()
        thumbnail = (built_site / 'assets/webssh-juno-poster.jpg').read_bytes()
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
        assert 'assets/webssh-themes.webp' in readme
        assert 'Watch the 60-second' not in readme
        assert 'Music:' not in readme

    def test_readme_shows_every_question_diagram_without_a_published_page(self):
        built_site = build_site(self.tmp_path())
        """The question diagrams are static images; no interactive page is published."""
        readme = (ROOT / 'README.md').read_text(encoding='utf-8')
        for slug in QUESTION_DIAGRAMS:
            assert f'src="docs/media/diagrams/{slug}.png"' in readme
        assert 'getwebssh.com/explain/' not in readme
        assert not (ROOT / 'site' / 'explain').exists()
        assert not (built_site / 'explain').exists()
