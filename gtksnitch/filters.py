import shlex
from dataclasses import dataclass, replace
from ipaddress import ip_address, ip_network

from .connection_groups import connection_hostname, destination_group
from .connection_review import review_key
from .connections import UNKNOWN_PROCESS

SEARCH_FIELDS = {'process', 'host', 'hostname', 'org', 'asn', 'ip', 'port', 'pid', 'local', 'city', 'country',
                 'protocol', 'state', 'firewall', 'unit', 'category', 'destination', 'domain', 'direction'}


def search_words(query):
    try:
        return shlex.split(query)
    except ValueError:
        # Keep searching while the user is still typing a quoted phrase.
        return query.replace('"', '').replace("'", '').split()


def exclude_domain(query, domain):
    match = f'domain:{domain}'
    exclusion = f'-{match}'
    words = [word for word in search_words(query) if word.casefold().rstrip('.') not in (match, exclusion)]
    return shlex.join([*words, exclusion])


def search_terms(query):
    for word in search_words(query):
        exclude = word.startswith('-') and len(word) > 1
        term = (word[1:] if exclude else word).casefold()
        field, _, value = term.partition(':')
        if field not in SEARCH_FIELDS or not value:
            yield exclude, '', term
        elif field == 'ip':
            try:
                yield exclude, 'network', ip_network(value, strict=False)
            except ValueError:
                yield exclude, field, value
        else:
            yield exclude, field, value


def matches_category(row, category):
    if category in ('classified', 'unclassified'):
        return bool(row.domain_matches) == (category == 'classified')
    return any(kind == category for kind, _ in row.domain_matches)


def matches_search(row, terms):
    fields = {
        'process': row.app, 'host': row.observed_host if row.observed_verdict else row.host,
        'ip': row.ip, 'port': str(row.port),
        'pid': row.pid, 'local': row.local_endpoint, 'city': row.place.city if row.place else '',
        'country': row.place.country if row.place else '', 'protocol': row.protocol, 'state': row.status,
        'firewall': (f'Blocked {row.status} by OpenSnitch {row.observed_rule}' if row.observed_blocked else
                     f'{row.status} by OpenSnitch {row.observed_rule}' if row.observed_verdict else
                     row.display_status if row.firewall_rule else ''), 'unit': row.cgroup,
        'org': row.organization, 'asn': f'AS{row.asn}' if row.asn is not None else '',
        'category': row.classification or 'Unclassified',
        'direction': row.direction,
        'destination': ' '.join(filter(None, (row.destination, row.service_host))),
    }
    owners = tuple(value for owner in row.owners for value in (owner.name, owner.executable) if value)
    for exclude, field, value in terms:
        if field == 'network':
            matched = ip_address(row.ip) in value
        elif field == 'pid':
            matched = value == row.pid or any(value == owner.pid for owner in row.owners)
        elif field == 'process':
            matched = any(value in item.casefold() for item in (row.app, *owners))
        elif field == 'asn':
            matched = value.removeprefix('as') == fields[field].removeprefix('AS')
        elif field == 'category' and value in ('classified', 'unclassified'):
            matched = matches_category(row, value)
        elif field == 'hostname':
            hostname = connection_hostname(row)
            matched = bool(hostname) and hostname == value.rstrip('.')
        elif field == 'domain':
            matched = destination_group(row)[0] == value.rstrip('.')
        elif field in ('port', 'country', 'protocol', 'direction'):
            matched = value == fields[field].casefold()
        elif field:
            matched = value in fields[field].casefold()
        else:
            matched = any(value in item.casefold() for item in (*fields.values(), *owners, row.endpoint, row.location))
        if matched == exclude:
            return False
    return True


@dataclass(frozen=True)
class FromNow:
    sampled_after: int
    events_after: float

    def apply(self, rows):
        # OpenSnitch supplies a wall-clock timestamp. Socket snapshots use the monotonic clock.
        return [row for row in rows if (row.last_seen > self.events_after if row.observed_verdict
                                       else row.first_seen_at > self.sampled_after)]


@dataclass(frozen=True)
class ConnectionFilters:
    query: str = ''
    scope: str = ''
    owner: str = ''
    protocol: str = ''
    family: str = ''
    location: str = ''
    state: str = ''
    firewall: str = ''
    traffic: str = ''
    process: str = ''
    hidden: frozenset[str] = frozenset()
    category: str = ''
    trace: str = ''
    review: str = ''
    direction: str = ''
    map_locations: frozenset[tuple[str, str]] = frozenset()

    def toggle_map_locations(self, locations):
        locations = frozenset(locations)
        selected = self.map_locations
        if locations <= selected:
            return replace(self, map_locations=selected - locations)
        return replace(self, map_locations=selected | locations)

    def apply(self, rows, activity=None, now=0, *, traced_keys=(), review_keys=()):
        terms = tuple(search_terms(self.query))
        activity = activity or {}
        return [row for row in rows if self.matches(row, activity, now, traced_keys=traced_keys, review_keys=review_keys)
                and (not terms or matches_search(row, terms))]

    def matches(self, row, activity, now, *, traced_keys=(), review_keys=()):
        if self.trace and row.key not in traced_keys:
            return False
        if self.review and ((row.observed_verdict and not row.review_mode) or review_key(row) not in review_keys):
            return False
        if self.hidden and not self.hidden.isdisjoint(row.process_names):
            return False
        if self.process and self.process not in row.process_names:
            return False
        if (self.scope == 'public' and row.local) or (self.scope == 'local' and not row.local):
            return False
        if self.scope == 'loopback' and not ip_address(row.ip).is_loopback:
            return False
        if self.owner == 'known' and row.app == UNKNOWN_PROCESS:
            return False
        if self.owner == 'unknown' and row.app != UNKNOWN_PROCESS:
            return False
        if (self.owner == 'confirmed' and row.owner_source not in ('ss', 'proc', 'udp-socket-create')
                and not (row.observed_verdict and row.owners)):
            return False
        if self.owner == 'service' and row.owner_source != 'cgroup':
            return False
        if self.protocol and row.protocol != self.protocol:
            return False
        if self.direction and row.direction != self.direction:
            return False
        if self.family and (':' in row.ip) != (self.family == 'IPv6'):
            return False
        if self.location and bool(row.place) != (self.location == 'mapped'):
            return False
        if self.map_locations:
            place = row.place
            if place is None or ((place.city, place.country) not in self.map_locations
                                 and ('', place.country) not in self.map_locations):
                return False
        if self.state and row.status != self.state:
            return False
        if self.firewall:
            if self.firewall == 'observed-deny':
                if not row.observed_blocked:
                    return False
            else:
                action = row.observed_verdict or (row.firewall_rule.action if row.firewall_rule else 'unmatched')
                if self.firewall != ('deny' if row.observed_blocked else action):
                    return False
        if self.category and not matches_category(row, self.category):
            return False
        if self.traffic:
            up, down = activity.get(row.key, (0, 0))
            deadline = up if self.traffic == 'sending' else down if self.traffic == 'receiving' else max(up, down)
            return deadline > now
        return True
