from functools import lru_cache
from ipaddress import ip_address

import gi

gi.require_version('Soup', '3.0')
from gi.repository import GLib, Soup


@lru_cache(maxsize=4096)
def registrable_domain(host):
    try:
        return Soup.tld_get_base_domain(host) or ''
    except GLib.Error:
        return ''


def base_domain(host):
    return registrable_domain(host) or host


def connection_hostname(row):
    host = (row.observed_host or row.service_host or row.host).rstrip('.').casefold()
    if host:
        try:
            ip_address(host)
        except ValueError:
            return host
    return ''


def destination_group(row):
    host = connection_hostname(row)
    return (base_domain(host), host) if host else ('No hostname', row.ip or 'Unknown host')


def group_path(row, grouping):
    if grouping == 'flat':
        return ()
    domain, host = destination_group(row)
    if grouping == 'domain':
        return domain, row.app, host
    path = row.app, domain, host
    if grouping == 'country':
        country = row.place.country if row.place else ''
        return ((country or ('Local network' if row.local else 'Unknown country')), *path)
    return path
