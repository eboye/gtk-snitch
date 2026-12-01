from functools import lru_cache
import gzip
import json
from pathlib import Path
import re
import unicodedata
from xml.sax.saxutils import escape, quoteattr
from zlib import crc32

from gi.repository import Gio, GLib

from .dns_cache import normalized_hostname


LOGO_DIRECTORY = Path(__file__).resolve().parent / 'assets' / 'organization-logos'
CATALOG_FILE = LOGO_DIRECTORY / 'simple-icons.json.gz'
COMPANY_SUFFIX = re.compile(
    r'(?: (?:inc(?:orporated)?|corp(?:oration)?|l l c|llc|l l p|llp|ltd|limited|pty|'
    r'gmbh|a g|ag|s a s|sas|s a|sa|s r l|srl|b v|bv|n v|nv|plc|p l c|pvt|co))+$',
)
BADGE_COLORS = ('#43537D', '#356050', '#624975', '#71513F', '#335D68', '#515D37')
PNG_LOGOS = {'ite-serbia', 'netactuate', 'oracle'}
DOMAIN_LOGOS = {
    'gtk.org': 'gtk',
    'google.com': 'google',
    'euprava.gov.rs': 'ite-serbia',
    'netactuate.com': 'netactuate',
    'oracle.com': 'oracle',
    'zenlayer.com': 'zenlayer',
}
LOGOS = {
    'cloudflare': 'cloudflare',
    'cloudflare inc': 'cloudflare',
    'cloudflarenet': 'cloudflare',
    'google': 'google',
    'google inc': 'google',
    'google llc': 'google',
    'amazon com inc': 'amazon',
    'amazon com llc': 'amazon',
    'amazon data services ireland limited': 'aws',
    'amazon data services no va': 'aws',
    'amazon web services': 'aws',
    'amazon web services inc': 'aws',
    'amazon aes': 'aws',
    'amazon 02': 'aws',
    'microsoft': 'microsoft',
    'microsoft corp': 'microsoft',
    'microsoft corporation': 'microsoft',
    'facebook': 'facebook',
    'facebook inc': 'facebook',
    'facebook ireland ltd': 'facebook',
    'meta platforms inc': 'meta',
    'meta platforms ireland limited': 'meta',
    'github': 'github',
    'github inc': 'github',
    'fastly': 'fastly',
    'fastly inc': 'fastly',
    'zenlayer': 'zenlayer',
    'zenlayer inc': 'zenlayer',
    'telegram messenger': 'telegram',
    'telegram messenger inc': 'telegram',
    'telegram messenger llp': 'telegram',
    'haproxy technologies': 'haproxy',
    'haproxy technologies inc': 'haproxy',
    'haproxy technologies sas': 'haproxy',
    'netactuate': 'netactuate',
    'netactuate inc': 'netactuate',
    'oracle corporation': 'oracle',
    'oracle cloud infrastructure': 'oracle',
    'hetzner online gmbh': 'hetzner',
    'hetzner online ag': 'hetzner',
    'akamai international b v': 'akamai',
    'akamai technologies inc': 'akamai',
    'akamai technologies': 'akamai',
    'digitalocean': 'digitalocean',
    'digitalocean llc': 'digitalocean',
    'ovh sas': 'ovh',
    'ovhcloud': 'ovh',
    'kancelarija za informacione tehnologije i elektronsku upravu': 'ite-serbia',
}


def normalized_name(name):
    name = unicodedata.normalize('NFKC', name).casefold()
    return ' '.join(re.findall(r'[^\W_]+', name))


@lru_cache(maxsize=1)
def brand_catalog():
    try:
        with gzip.open(CATALOG_FILE, 'rt', encoding='utf-8') as catalog:
            records = json.load(catalog)
    except (OSError, ValueError, EOFError):
        return {}, {}
    brands = {}
    domains = {}
    for title, color, path, hosts in records:
        name = normalized_name(title)
        if name:
            # Different brands can become identical after case and punctuation normalization.
            brands[name] = (color, path) if name not in brands else None
            for host in hosts:
                domains[host] = title if host not in domains else None
    return brands, domains


def svg_icon(content):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{content}</svg>'
    return Gio.BytesIcon.new(GLib.Bytes.new(svg.encode()))


def brand_icon(color, path):
    red, green, blue = bytes.fromhex(color)
    brightness = (red * 299 + green * 587 + blue * 114) / 1000
    background = '#F5F6F8' if brightness < 140 else '#263044'
    return svg_icon(
        f'<rect width="24" height="24" rx="5" fill="{background}"/>'
        f'<path transform="translate(3 3) scale(.75)" fill="#{color}" d={quoteattr(path)}/>',
    )


def initials_icon(name):
    words = name.split()
    initials = ''.join(word[0] for word in words[:2]) if len(words) > 1 else words[0][:2]
    initials = escape(initials.upper()[:2])
    color = BADGE_COLORS[crc32(name.encode()) % len(BADGE_COLORS)]
    return svg_icon(
        f'<rect width="24" height="24" rx="5" fill="{color}"/>'
        f'<text x="12" y="16.5" text-anchor="middle" font-family="sans-serif" '
        f'font-size="12" font-weight="bold" fill="#FFFFFF">{initials}</text>',
    )


def bundled_logo(brand):
    suffix = 'png' if brand in PNG_LOGOS else 'svg'
    file = Gio.File.new_for_path(str(LOGO_DIRECTORY / f'{brand}.{suffix}'))
    return Gio.FileIcon.new(file)


@lru_cache(maxsize=256)
def organization_logo(organization):
    name = normalized_name(organization)
    if not name:
        return None
    company = COMPANY_SUFFIX.sub('', name)
    if brand := LOGOS.get(name, LOGOS.get(company)):
        return bundled_logo(brand)

    # A match identifies the ASN operator, so keep matching to whole company names.
    brands, _ = brand_catalog()
    if mark := brands.get(name, brands.get(company)):
        return brand_icon(*mark)
    return initials_icon(company)


@lru_cache(maxsize=1024)
def destination_logo(host, *, fallback=False):
    domain_name = normalized_hostname(host)
    if not domain_name:
        return None
    _, domains = brand_catalog()
    labels = domain_name.split('.')
    for index in range(len(labels) - 1):
        domain = '.'.join(labels[index:])
        if brand := DOMAIN_LOGOS.get(domain):
            return bundled_logo(brand)
        if title := domains.get(domain):
            return organization_logo(title)
    return Gio.ThemedIcon.new('web-browser-symbolic') if fallback else None


def connection_destination_logo(connection, favicons=None):
    host = connection.service_host or connection.host
    if logo := destination_logo(host):
        return logo
    if (favicons is not None and not connection.key.startswith('shared/') and connection.service_host
            and not connection.local and connection.port in (80, 443)):
        if icon := favicons.lookup(host, connection.ip, fetch=not connection.last_seen):
            return icon
    return destination_logo(host, fallback=bool(connection.service_host))
