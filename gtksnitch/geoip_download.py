import gzip
import hashlib
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from fcntl import LOCK_EX, flock
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from urllib.request import HTTPRedirectHandler, Request, build_opener

MMDB_MAX_BYTES = 512 * 1024 * 1024
RELEASE_PAGE_MAX_BYTES = 1024 * 1024
RELEASE_PAGE = 'https://db-ip.com/db/download/ip-to-{edition}-lite'
DOWNLOAD_BASE = 'https://download.db-ip.com/free/'
DATABASE_TYPES = {
    'city': ('DBIP-City-Lite',),
    'asn': ('DBIP-ASN-Lite', 'DBIP-ASN-Lite (compat=GeoLite2-ASN)'),
}


class NoGeoIPRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('DB-IP returned an unexpected redirect.')


def open_geoip_download(url):
    request = Request(url, headers={'User-Agent': 'GTKSnitch/0.1'})
    return build_opener(NoGeoIPRedirect()).open(request, timeout=30)


class DatabaseCards(HTMLParser):
    """Keep each file's digest paired with the link inside its download card."""

    def __init__(self):
        super().__init__()
        self.cards = []
        self.depth = 0
        self.tag = self.field = None
        self.text = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'div':
            if self.depth:
                self.depth += 1
            elif 'card' in (attrs.get('class') or '').split():
                self.depth = 1
                self.fields, self.links = {}, []
                self.tag = self.field = None
        elif self.depth:
            if tag in ('dt', 'dd'):
                self.tag = tag
                self.text.clear()
            elif tag == 'a' and attrs.get('href'):
                self.links.append(attrs['href'])

    def handle_data(self, data):
        if self.tag is not None:
            self.text.append(data)

    def handle_endtag(self, tag):
        if not self.depth:
            return
        if tag == 'div':
            self.depth -= 1
            if not self.depth:
                self.cards.append((self.fields, self.links))
                self.tag = None
        elif tag == self.tag:
            value = ''.join(self.text).strip().casefold()
            self.tag = None
            if tag == 'dt':
                self.field = value
            elif self.field is not None:
                self.fields[self.field] = value if self.field not in self.fields else ''
                self.field = None


@dataclass(frozen=True)
class GeoIPRelease:
    month: str
    url: str
    algorithm: str
    digest: str


def read_geoip_release(page, edition):
    if len(page) > RELEASE_PAGE_MAX_BYTES:
        raise ValueError('The DB-IP release page exceeds the size limit.')
    pattern = re.compile(re.escape(f'{DOWNLOAD_BASE}dbip-{edition}-lite-')
                         + r'([0-9]{4}-(?:0[1-9]|1[0-2]))\.mmdb\.gz')
    cards = DatabaseCards()
    cards.feed(page.decode('utf-8'))
    cards.close()
    matches = [(fields, link, match[1]) for fields, links in cards.cards if fields.get('format') == 'mmdb'
               for link in links if (match := pattern.fullmatch(link))]
    if len(matches) != 1:
        raise ValueError('The DB-IP release page did not identify one official MMDB download.')
    fields, url, month = matches[0]
    for algorithm, length in (('sha256', 64), ('sha1', 40)):
        key = f'{algorithm}sum'
        if key in fields:
            digest = fields[key]
            if re.fullmatch(r'[0-9a-f]{%d}' % length, digest):
                return GeoIPRelease(month, url, algorithm, digest)
            break
    raise ValueError('The DB-IP release did not publish a valid MMDB checksum.')


def geoip_month(timestamp):
    return datetime.fromtimestamp(timestamp, UTC).strftime('%Y-%m')


def database_build(reader, edition):
    metadata = reader.metadata()
    if metadata.database_type not in DATABASE_TYPES[edition]:
        raise ValueError(f'The database is not the expected DB-IP {edition} Lite edition.')
    build = metadata.build_epoch
    if type(build) is not int or build <= 0:
        raise ValueError('The database has an invalid build timestamp.')
    return build


def installed_geoip_build(target, *, asn=False):
    import maxminddb

    try:
        with maxminddb.open_database(target) as reader:
            build = database_build(reader, 'asn' if asn else 'city')
        geoip_month(build)  # Reject an unreadable timestamp before using it for update scheduling.
        return build
    except (OSError, ValueError, OverflowError, RuntimeError):
        return None


def copy_bounded(source, output, *, digest=None):
    while chunk := source.read(1024 * 1024):
        if output.tell() + len(chunk) > MMDB_MAX_BYTES:
            raise ValueError('The downloaded database exceeds the size limit.')
        output.write(chunk)
        if digest is not None:
            digest.update(chunk)


def install_geoip(target, *, asn=False, allow_previous=True):
    import maxminddb

    edition = 'asn' if asn else 'city'
    record_key = 'autonomous_system_number' if asn else 'location'
    now = time()
    month_start = datetime.fromtimestamp(now, UTC).replace(day=1)
    allowed = {month_start.strftime('%Y-%m')}
    if allow_previous:
        allowed.add((month_start - timedelta(days=1)).strftime('%Y-%m'))
    with open_geoip_download(RELEASE_PAGE.format(edition=edition)) as page:
        release = read_geoip_release(page.read(RELEASE_PAGE_MAX_BYTES + 1), edition)
    if release.month not in allowed:
        raise ValueError(f'DB-IP lists release {release.month}, outside the expected update window.')

    target.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=target.parent, prefix='.geoip-') as directory:
        folder = Path(directory)
        archive, candidate = folder / 'download.gz', folder / 'database.mmdb'
        with open_geoip_download(release.url) as response, archive.open('wb') as output:
            copy_bounded(response, output)
        checksum = hashlib.new(release.algorithm)
        with gzip.open(archive, 'rb') as source, candidate.open('wb') as output:
            copy_bounded(source, output, digest=checksum)
        if checksum.hexdigest() != release.digest:
            raise ValueError('The downloaded database did not match the published checksum.')
        with maxminddb.open_database(candidate) as reader:
            build = database_build(reader, edition)
            if build > now:
                raise ValueError('The downloaded database has a future build timestamp.')
            if geoip_month(build) != release.month:
                raise ValueError('The database build month does not match the published release.')
            if record_key not in (reader.get('1.1.1.1') or {}):
                raise ValueError(f'The downloaded database is missing its expected {edition} records.')

        # Compare under the same lock used by other installs into this path.
        with target.with_name(f'{target.name}.lock').open('a') as lock:
            flock(lock, LOCK_EX)
            installed = installed_geoip_build(target, asn=asn)
            if installed is not None and build < installed:
                raise ValueError('The downloaded database would downgrade the installed build.')
            os.replace(candidate, target)
    return release.month, target
