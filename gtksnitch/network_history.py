import json
from time import time

from .firewall import MAX_RULE_TIMESTAMP, WIFI_CONNECTION_ID
from .preferences import write_settings

NETWORK_KINDS = {'802-11-wireless': 'Wi-Fi', '802-3-ethernet': 'Ethernet', 'vpn': 'VPN', 'wireguard': 'VPN'}
MAX_NETWORK_VISITS = 256


def read_network_history(path):
    try:
        records = json.loads(path.read_text(encoding='utf-8'))
    except (FileNotFoundError, ValueError):
        return []
    if not isinstance(records, list):
        return []
    return [row for row in records[-MAX_NETWORK_VISITS:] if valid_visit(row)]


def valid_visit(row):
    return (isinstance(row, dict) and all(isinstance(row.get(key), str) for key in ('uuid', 'name', 'type', 'activation'))
            and WIFI_CONNECTION_ID.fullmatch(row['uuid']) and row['type'] in NETWORK_KINDS
            and 0 < len(row['name']) <= 255 and row['name'].isprintable() and len(row['activation']) <= 128
            and type(row.get('time')) is int and 0 <= row['time'] < MAX_RULE_TIMESTAMP)


class NetworkHistory:
    def __init__(self, firewall):
        self.firewall = firewall
        self.seen = set()

    def observe(self, connections):
        observations = []
        now = int(time())
        for connection in connections:
            if not (activation := connection.get('Activation')):
                continue
            visit = {'uuid': connection['Uuid'], 'name': connection['Id'], 'type': connection['Type'],
                     'activation': f'{self.firewall.boot_id}/{activation}', 'time': now}
            if valid_visit(visit):
                observations.append(visit)

        seen = {(row['uuid'], row['activation']) for row in observations}
        added = seen - self.seen
        if added:
            target = self.firewall.network_history_path
            with self.firewall.transaction(editing=()):
                history = read_network_history(target)
                existing = {(row['uuid'], row['activation']) for row in history}
                unseen = added - existing
                fresh = [row for row in observations if (row['uuid'], row['activation']) in unseen]
                if fresh:
                    write_settings(target, [*history, *fresh][-MAX_NETWORK_VISITS:])
        self.seen = seen
