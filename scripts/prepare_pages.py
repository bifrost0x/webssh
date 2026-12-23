"""Build the static product site."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from html import escape
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil


SITE_URL = 'https://getwebssh.com/'
SECURITY_CONTACT = 'dwight@scranton.de'
SECURITY_ADVISORY = 'https://github.com/bifrost0x/webssh/security/advisories/new'
SECURITY_POLICY = 'https://github.com/bifrost0x/webssh/blob/main/SECURITY.md'
# RFC 9116 asks for an expiry under one year. Every deployment renews it.
SECURITY_TXT_LIFETIME = timedelta(days=335)
PUBLIC_PAGES = {
    'index.html': 'Home',
    'features.html': 'Features',
    'demo.html': 'Demo',
    'self-hosting.html': 'Self-hosting',
    'proxmox.html': 'Proxmox',
    'unraid.html': 'Unraid',
    'compare.html': 'Compare',
    'security.html': 'Security',
    'impressum.html': 'Legal notice',
    'privacy.html': 'Privacy notice',
}


class SearchMetadata(HTMLParser):
    """Read the same title, description and canonical URL that visitors receive."""

    def __init__(self, text):
        super().__init__()
        self.titles = []
        self.descriptions = []
        self.canonicals = []
        self.policies = []
        self._title = None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'title':
            self._title = []
        elif tag == 'meta' and attrs.get('name') == 'description':
            self.descriptions.append(attrs.get('content', ''))
        elif tag == 'meta' and attrs.get('http-equiv') == 'Content-Security-Policy':
            self.policies.append(attrs.get('content', ''))
        elif tag == 'link' and attrs.get('rel') == 'canonical':
            self.canonicals.append(attrs.get('href', ''))

    def handle_data(self, data):
        if self._title is not None:
            self._title.append(data)

    def handle_endtag(self, tag):
        if tag == 'title' and self._title is not None:
            self.titles.append(''.join(self._title))
            self._title = None


def add_search_metadata(output: Path) -> None:
    """Package consistent crawlable metadata without adding a browser dependency."""
    if {path.name for path in output.glob('*.html')} != set(PUBLIC_PAGES):
        raise ValueError('Authored pages and public page inventory differ')
    urls = []
    titles = set()
    descriptions = set()
    for filename, label in PUBLIC_PAGES.items():
        path = output / filename
        html = path.read_text(encoding='utf-8')
        metadata = SearchMetadata(html)
        url = SITE_URL + ('' if filename == 'index.html' else filename)
        if (len(metadata.titles) != 1 or not metadata.titles[0]
                or len(metadata.descriptions) != 1 or not metadata.descriptions[0]
                or metadata.canonicals != [url] or len(metadata.policies) != 1
                or html.count('</head>') != 1):
            raise ValueError(f'Invalid search metadata in {filename}')
        title, description = metadata.titles[0], metadata.descriptions[0]
        if title in titles or description in descriptions:
            raise ValueError(f'Duplicate search metadata in {filename}')
        titles.add(title)
        descriptions.add(description)
        urls.append(url)
        nodes = [{
            '@type': 'WebPage', '@id': url + '#webpage', 'url': url,
            'name': title, 'description': description, 'inLanguage': 'en',
            'isPartOf': {'@id': SITE_URL + '#website'},
            'about': {'@id': SITE_URL + '#software'},
        }]
        if filename == 'index.html':
            nodes.extend([
                {'@type': 'WebSite', '@id': SITE_URL + '#website', 'url': SITE_URL,
                 'name': 'WebSSH', 'inLanguage': 'en',
                 'publisher': {'@id': SITE_URL + '#maintainer'}},
                {'@type': 'SoftwareSourceCode', '@id': SITE_URL + '#software',
                 'name': 'WebSSH', 'url': SITE_URL, 'description': description,
                 'codeRepository': 'https://github.com/bifrost0x/webssh',
                 'license': 'https://github.com/bifrost0x/webssh/blob/main/LICENSE',
                 'programmingLanguage': ['Go', 'JavaScript'],
                 'runtimePlatform': 'Linux (container image or release binary)',
                 'author': {'@id': SITE_URL + '#maintainer'},
                 'image': SITE_URL + 'assets/session-workspace.png'},
                {'@type': 'Person', '@id': SITE_URL + '#maintainer',
                 'name': 'Marcel Graewer', 'url': SITE_URL + 'impressum.html'},
            ])
        else:
            nodes[0]['breadcrumb'] = {'@id': url + '#breadcrumb'}
            nodes.append({
                '@type': 'BreadcrumbList', '@id': url + '#breadcrumb',
                'itemListElement': [
                    {'@type': 'ListItem', 'position': 1, 'name': 'Home', 'item': SITE_URL},
                    {'@type': 'ListItem', 'position': 2, 'name': label, 'item': url},
                ],
            })
        if filename == 'demo.html':
            video_id = url + '#video'
            nodes[0]['mainEntity'] = {'@id': video_id}
            nodes.append({
                '@type': 'VideoObject', '@id': video_id,
                'name': 'All your servers in one browser tab',
                'description': description,
                'thumbnailUrl': [SITE_URL + 'assets/webssh-juno-poster.jpg'],
                'contentUrl': SITE_URL + 'assets/webssh-juno.mp4',
                'url': url,
                'uploadDate': '2026-12-23T00:00:00+01:00',
                'duration': 'PT2M48S', 'inLanguage': 'en',
                'width': 1920, 'height': 1080,
                'about': {'@id': SITE_URL + '#software'},
            })
        structured = json.dumps({'@context': 'https://schema.org', '@graph': nodes},
                                ensure_ascii=False, separators=(',', ':')).replace('<', '\\u003c')
        digest = base64.b64encode(hashlib.sha256(structured.encode('utf-8')).digest()).decode('ascii')
        policy = metadata.policies[0]
        if policy.count("script-src 'self';") != 1:
            raise ValueError(f'Unexpected authored page script policy in {filename}')
        html = html.replace(policy, policy.replace("script-src 'self';", f"script-src 'self' 'sha256-{digest}';"), 1)
        image = SITE_URL + 'assets/session-workspace.png'
        image_alt = 'WebSSH browser workspace with an SSH terminal and SFTP files side by side'
        image_type, image_size = 'image/png', ('2560', '1440')
        if filename == 'demo.html':
            image = SITE_URL + 'assets/webssh-juno-poster.jpg'
            image_alt = 'WebSSH video: all of it, one tab, with the city map of a home lab'
            image_type, image_size = 'image/jpeg', ('1920', '1080')
        tags = {
            'og:type': 'website', 'og:site_name': 'WebSSH', 'og:locale': 'en_US',
            'og:title': title, 'og:description': description, 'og:url': url,
            'og:image': image, 'og:image:type': image_type,
            'og:image:width': image_size[0],
            'og:image:height': image_size[1], 'og:image:alt': image_alt,
        }
        social = ''.join(f'  <meta property="{key}" content="{escape(value, quote=True)}">\n'
                         for key, value in tags.items())
        twitter = {'twitter:card': 'summary_large_image', 'twitter:title': title,
                   'twitter:description': description, 'twitter:image': image,
                   'twitter:image:alt': image_alt}
        social += ''.join(f'  <meta name="{key}" content="{escape(value, quote=True)}">\n'
                          for key, value in twitter.items())
        social += '  <meta name="robots" content="index, follow, max-image-preview:large">\n'
        social += f'  <script type="application/ld+json">{structured}</script>\n'
        html = html.replace('</head>', social + '</head>', 1)
        path.write_text(html, encoding='utf-8', newline='\n')
    entries = ''.join(f'  <url><loc>{escape(url)}</loc></url>\n' for url in urls)
    (output / 'sitemap.xml').write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + entries + '</urlset>\n', encoding='utf-8', newline='\n')
    (output / 'robots.txt').write_text(
        'User-agent: *\nAllow: /\n\nSitemap: ' + SITE_URL + 'sitemap.xml\n',
        encoding='utf-8', newline='\n')


def security_txt(now: datetime) -> str:
    """Point researchers to the private reporting channels of SECURITY.md."""
    expires = (now.astimezone(timezone.utc) + SECURITY_TXT_LIFETIME).replace(microsecond=0)
    return (f'Contact: mailto:{SECURITY_CONTACT}\n'
            f'Contact: {SECURITY_ADVISORY}\n'
            f'Expires: {expires.strftime("%Y-%m-%dT%H:%M:%SZ")}\n'
            f'Policy: {SECURITY_POLICY}\n'
            'Preferred-Languages: en, de\n'
            f'Canonical: {SITE_URL}.well-known/security.txt\n')


def prepare_pages(root: Path, output: Path, now: datetime | None = None) -> None:
    # A fresh directory prevents files from an older build entering the artifact.
    output.mkdir(parents=True, exist_ok=False)
    shutil.copytree(root / 'site', output, dirs_exist_ok=True)
    for name in ('LICENSE', 'THIRD-PARTY-NOTICES', 'NOTICE'):
        shutil.copyfile(root / name, output / name)
    add_search_metadata(output)
    # assets/webssh-logo.svg has fixed capture-theme colors. The app logo takes
    # its colors from theme variables, which a plain <img> does not have.
    shutil.copytree(root / 'assets', output / 'assets', dirs_exist_ok=True)
    resources = {
        'static/images/theme-backgrounds/carbon-glass.webp': 'carbon-glass.webp',
        'static/vendor/material-icons/LICENSE': 'material-icons-LICENSE',
    }
    for source, target in resources.items():
        shutil.copyfile(root / source, output / 'assets' / target)
    (output / '.nojekyll').touch()
    (output / '.well-known').mkdir()
    (output / '.well-known/security.txt').write_text(
        security_txt(now or datetime.now(timezone.utc)), encoding='utf-8', newline='\n')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('_site'))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    prepare_pages(root, args.output)
    print(f'Pages artifact prepared at {args.output}')


if __name__ == '__main__':
    main()
