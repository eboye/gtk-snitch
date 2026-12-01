"""Terminal access to recorded traffic and the GTKSnitch host helper."""

import argparse
import csv
import json
import sqlite3
import sys
from datetime import datetime
from time import sleep, time

from .filters import ConnectionFilters
from .firewall import SHARED_PROFILE_LABEL, FirewallError
from .host_client import HostClient
from .live import HIDDEN_CONNECTION
from .traffic_range import TRAFFIC_CSV_FIELDS, csv_timestamp, traffic_csv_row
from .traffic_store import TrafficStore


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is not None:
            return parsed.timestamp()
    except (ValueError, OverflowError, OSError):
        pass
    raise argparse.ArgumentTypeError('Use an ISO 8601 date and time with a timezone, such as 2026-11-30T20:00:00Z.')


def parser():
    cli = argparse.ArgumentParser(prog='gtksnitch cli', description='Read traffic history and manage saved firewall policy.')
    sections = cli.add_subparsers(dest='section', required=True)
    traffic = sections.add_parser('traffic', help='Export or follow recorded traffic as CSV')
    commands = traffic.add_subparsers(dest='command', required=True)
    for name in ('export', 'stream'):
        command = commands.add_parser(name)
        command.add_argument('--since', type=timestamp, help='Read samples ending after this time (ISO 8601)')
        command.add_argument('--query', default='', help='Filter by process, hostname, IP, port, or other search terms')
        if name == 'export':
            command.add_argument('--until', type=timestamp, help='Include samples ending at or before this time')
    rules = sections.add_parser('rules', help='List, enable, disable, or move saved rules')
    commands = rules.add_subparsers(dest='command', required=True)
    commands.add_parser('list')
    for name in ('enable', 'disable', 'move'):
        command = commands.add_parser(name)
        command.add_argument('rule_id', metavar='RULE_ID')
        if name == 'move':
            command.add_argument('profile_id', metavar='PROFILE_ID')
    profiles = sections.add_parser('profiles', help='List, create, rename, or activate firewall profiles')
    commands = profiles.add_subparsers(dest='command', required=True)
    commands.add_parser('list')
    commands.add_parser('create').add_argument('name')
    for name in ('activate', 'rename'):
        command = commands.add_parser(name)
        command.add_argument('profile_id', metavar='PROFILE_ID')
        if name == 'rename':
            command.add_argument('name')
    return cli


def write_sample(writer, sample, filters):
    rows = {row.key: row for row in sample.rows if any(sample.deltas.get(row.key, ()))}
    rows.update((row.key, row) for row in sample.events)
    visible = filters.apply((row for row in rows.values() if row.key != HIDDEN_CONNECTION.key),
                            sample.activity, sample.sampled_at)
    start, end = csv_timestamp(sample.started_at), csv_timestamp(sample.ended_at)
    for row in visible:
        counts = sample.deltas.get(row.key, (None, None))
        writer.writerow(traffic_csv_row(start, end, row, row, counts))


def export_traffic(arguments, output):
    store = TrafficStore()
    stream = arguments.command == 'stream'
    cursor = arguments.since if arguments.since is not None else time() if stream else float('-inf')
    until = None if stream else arguments.until
    if until is not None and until <= cursor:
        raise ValueError('--until must be later than --since.')
    writer = csv.writer(output)
    writer.writerow(TRAFFIC_CSV_FIELDS)
    filters = ConnectionFilters(query=arguments.query)
    batch_size = 128
    while True:
        through = time() if until is None else until
        while samples := store.read_recorded(cursor, through, limit=batch_size):
            for sample in samples:
                write_sample(writer, sample, filters)
            cursor = samples[-1].ended_at
            if len(samples) < batch_size:
                break
        output.flush()
        if not stream:
            return
        sleep(1)


def admin_command(arguments):
    host = HostClient()
    if arguments.section == 'profiles':
        if arguments.command == 'list':
            policy, _ = host.read_policy_with_usage()
            return {'active': policy.active_profile or 'shared',
                    'profiles': {'shared': SHARED_PROFILE_LABEL, **policy.profiles}}
        if arguments.command == 'create':
            return {'profile_id': host.create_profile(arguments.name)}
        identifier = '' if arguments.profile_id == 'shared' else arguments.profile_id
        if arguments.command == 'rename':
            return {'profile_id': host.rename_profile(identifier, arguments.name)}
        return {'active': host.set_active_profile(identifier) or 'shared'}

    policy, _ = host.read_policy_with_usage()
    if arguments.command == 'list':
        return [rule.to_record() for rule in policy.rules]
    rule = next((rule for rule in policy.rules if rule.id == arguments.rule_id), None)
    if rule is None:
        raise FirewallError('No saved rule has that ID.')
    if arguments.command == 'move':
        identifier = '' if arguments.profile_id == 'shared' else arguments.profile_id
        return {'changed': host.bulk_update_rules((rule,), profile=identifier)}
    return {'changed': host.bulk_update_rules((rule,), enabled=arguments.command == 'enable')}


def main(argv=None, *, stdout=None, stderr=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    arguments = parser().parse_args(argv)
    try:
        if arguments.section == 'traffic':
            export_traffic(arguments, stdout)
        else:
            print(json.dumps(admin_command(arguments), indent=2), file=stdout)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    except (FirewallError, OSError, sqlite3.Error, ValueError) as error:
        print(f'GTKSnitch: {error}', file=stderr)
        return 1
    return 0
