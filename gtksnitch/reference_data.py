import json
import logging
import os
import re
from dataclasses import asdict, dataclass, field, replace
from http.client import HTTPException
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .connections import DESTINATION_CATEGORIES
from .geoip_download import geoip_month, install_geoip, installed_geoip_build
from .hostnames import normalized_host
from .live import asn_database_path, database_path
from .preferences import settings_path, write_settings

FILTER_MAX_BYTES = 32 * 1024 * 1024
LIST_INTERVAL = 24 * 60 * 60
MAX_CUSTOM_LISTS = 24
FILTER_KEY = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
HOST_RULE = re.compile(r'(@@)?\|\|([^/^$|]+)\^')
LOGGER = logging.getLogger(__name__)


def check_list_url(url):
    parts = urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
            or parts.password is not None or not url.isprintable() or any(c.isspace() for c in url)):
        raise ValueError('Enter an HTTPS URL for the list, without login details.')
    return url


@dataclass(frozen=True)
class FilterSource:
    key: str
    name: str
    category: str
    url: str
    syntax: str = 'adblock'
    enabled: bool = field(default=True, compare=False)

    def __post_init__(self):
        if (not isinstance(self.key, str) or not FILTER_KEY.fullmatch(self.key)
                or not isinstance(self.name, str) or not self.name.isprintable() or not 1 <= len(self.name) <= 100
                or self.category not in tuple(DESTINATION_CATEGORIES) or self.syntax not in ('adblock', 'hosts')
                or type(self.enabled) is not bool or not isinstance(self.url, str) or len(self.url) > 2048):
            raise ValueError('Enter a valid name, category, and format for the list.')
        check_list_url(self.url)


FILTER_SOURCES = (
    FilterSource('easylist', 'EasyList', 'ads', 'https://easylist.to/easylist/easylist.txt'),
    FilterSource('easyprivacy', 'EasyPrivacy', 'tracker', 'https://easylist.to/easylist/easyprivacy.txt'),
    FilterSource('ublock-privacy', 'uBlock Origin Privacy', 'tracker',
                 'https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt'),
    FilterSource('adguard-base', 'AdGuard Base', 'ads',
                 'https://filters.adtidy.org/extension/chromium/filters/2_optimized.txt'),
    FilterSource('adguard-tracking', 'AdGuard Tracking Protection', 'tracker',
                 'https://filters.adtidy.org/extension/chromium/filters/3_optimized.txt'),
)


def filter_settings_path():
    return settings_path().with_name('blocklists.json')


def load_filter_sources():
    try:
        data = json.loads(filter_settings_path().read_text(encoding='utf-8'))
    except (ValueError, OSError):
        return FILTER_SOURCES
    if not isinstance(data, dict):
        return FILTER_SOURCES
    disabled = data.get('disabled')
    disabled = {value for value in disabled if isinstance(value, str)} if isinstance(disabled, list) else set()
    sources = {source.key: replace(source, enabled=source.key not in disabled) for source in FILTER_SOURCES}
    records = data.get('custom')
    for item in records[:MAX_CUSTOM_LISTS] if isinstance(records, list) else ():
        try:
            source = FilterSource(**item)
        except (TypeError, ValueError):
            continue
        sources.setdefault(source.key, source)
    return tuple(sources.values())


def save_filter_sources(sources):
    builtins = {source.key for source in FILTER_SOURCES}
    write_settings(filter_settings_path(), {
        'disabled': [source.key for source in sources if source.key in builtins and not source.enabled],
        'custom': [asdict(source) for source in sources if source.key not in builtins],
    })


def clear_filter_sources():
    filter_settings_path().unlink(missing_ok=True)


@dataclass(frozen=True)
class HostRules:
    domains: frozenset[str]
    exceptions: frozenset[str]


def parse_host_rules(lines, syntax='adblock'):
    domains, exceptions = set(), set()
    if syntax == 'hosts':
        for line in lines:
            parts = line.partition('#')[0].split()
            if len(parts) > 1:
                try:
                    address = ip_address(parts[0])
                except ValueError:
                    continue
                if not (address.is_loopback or address.is_unspecified):
                    continue
                parts = parts[1:]
            domains.update(host for part in parts if (host := normalized_host(part)))
        return HostRules(frozenset(domains), frozenset())

    conditional_depth = 0
    for line in lines:
        line = line.strip()
        if line.startswith('!#if '):
            conditional_depth += 1
        elif line == '!#endif':
            conditional_depth = max(0, conditional_depth - 1)
        if conditional_depth:
            continue
        match = HOST_RULE.fullmatch(line)
        if match is not None and (host := normalized_host(match[2])):
            (exceptions if match[1] else domains).add(host)
    return HostRules(frozenset(domains), frozenset(exceptions))


def hostname_suffixes(host):
    suffixes = set()
    while '.' in host:
        suffixes.add(host)
        host = host.partition('.')[2]
    return suffixes


def classify_host(hostname, lists):
    if not lists or not (host := normalized_host(hostname)):
        return ()
    suffixes = hostname_suffixes(host)
    return tuple((source.category, source.name) for source, rules in lists
                 if source.enabled
                 and (host in rules.domains if source.syntax == 'hosts' else not suffixes.isdisjoint(rules.domains))
                 and suffixes.isdisjoint(rules.exceptions))


def matching_blocklists(hostname, lists):
    if not lists or not (host := normalized_host(hostname)):
        return ()
    suffixes = hostname_suffixes(host)
    return tuple(source.key for source, rules in lists
                 if host in rules.domains and suffixes.isdisjoint(rules.exceptions))


def blocking_domains(rules):
    if not rules.exceptions:
        return rules.domains
    return frozenset(host for host in rules.domains if hostname_suffixes(host).isdisjoint(rules.exceptions))


def domain_list_directory():
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    return data / 'gtksnitch' / 'domain-lists'


def file_stamp(target):
    try:
        info = target.stat()
        return info.st_ino, info.st_size, info.st_mtime_ns
    except OSError:
        return None


def refresh_domain_lists(root, cache, sources=None):
    sources = load_filter_sources() if sources is None else sources
    for removed in cache.keys() - set(sources):
        del cache[removed]
    for source in sources:
        target = root / f'{source.key}.txt'
        stamp = file_stamp(target)
        previous_stamp, rules = cache.get(source, (None, None))
        if stamp == previous_stamp:
            continue
        if stamp is None:
            cache.pop(source, None)
            continue
        if stamp[1] <= FILTER_MAX_BYTES:
            try:
                with target.open(encoding='utf-8-sig') as data:
                    candidate = parse_host_rules(data, source.syntax)
            except (OSError, UnicodeError):
                pass
            else:
                if candidate.domains:
                    rules = candidate
        cache[source] = stamp, rules
    return tuple((source, cache[source][1]) for source in sources if source in cache and cache[source][1] is not None)


class HTTPSRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, check_list_url(newurl))


def open_download(url):
    request = Request(check_list_url(url), headers={'User-Agent': 'GTKSnitch/0.1'})
    return build_opener(HTTPSRedirect()).open(request, timeout=30)


def download_filter(root, source):
    with open_download(source.url) as response:
        content = response.read(FILTER_MAX_BYTES + 1)
    if len(content) > FILTER_MAX_BYTES or not parse_host_rules(content.decode('utf-8-sig').splitlines(), source.syntax).domains:
        raise ValueError('The downloaded list contains no usable hostname rules or exceeds the size limit.')
    root.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=root, prefix='.filter-') as directory:
        candidate = Path(directory) / source.key
        candidate.write_bytes(content)
        os.replace(candidate, root / f'{source.key}.txt')


def update_reference_data(stop, firewall=None, damaged=()):
    root = domain_list_directory()
    try:
        _, rules = firewall.read_state() if firewall is not None else (True, ())
        active = {rule.blocklist for rule in rules if rule.blocklist}
    except (OSError, RuntimeError, ValueError):
        active = set()
    for source in load_filter_sources():
        if stop.is_set():
            return
        if not source.enabled and source.key not in active:
            continue
        try:
            stamp = file_stamp(root / f'{source.key}.txt')
            if stamp is None or stamp[1] == 0 or time() - stamp[2] / 1_000_000_000 >= LIST_INTERVAL:
                download_filter(root, source)
        except (OSError, ValueError, HTTPException) as error:
            LOGGER.warning('Could not update %s: %s', source.name, error)
        if source.key in active and not stop.is_set():
            try:
                lists = refresh_domain_lists(root, {}, (source,))
                if lists:
                    firewall.change_blocklist(source.key, source.name, sorted(blocking_domains(lists[0][1])), 'refresh')
            except (OSError, RuntimeError, ValueError) as error:
                LOGGER.warning('Could not refresh OpenSnitch list %s: %s', source.name, error)

    for override, target, asn in (
        ('GTK_SNITCH_GEOIP_DATABASE', database_path(), False),
        ('GTK_SNITCH_ASN_DATABASE', asn_database_path(), True),
    ):
        if stop.is_set():
            return
        if os.environ.get(override):
            continue
        try:
            build = installed_geoip_build(target, asn=asn)
            replace_current = build is None or target in damaged
            if replace_current or geoip_month(build) < geoip_month(time()):
                install_geoip(target, asn=asn, allow_previous=replace_current)
        except (ImportError, OSError, ValueError, RuntimeError, EOFError, HTTPException) as error:
            LOGGER.warning('Could not update %s: %s', target.name, error)
