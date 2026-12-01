from collections import OrderedDict
from dataclasses import replace


def mark_first_seen(previous, current, sampled_at):
    previous_times = {row.key: row.first_seen_at for row in previous if not row.observed_verdict}
    return [row if row.observed_verdict else replace(row, first_seen_at=previous_times.get(row.key, sampled_at))
            for row in current]


class ConnectionHistory:
    def __init__(self, limit=500):
        self.limit = limit
        self.closed = OrderedDict()

    def capture(self, previous, current, last_seen):
        live = {row.key for row in current}
        for row in current:
            if row.captured_at and row.state == 'Closed':
                self.closed[row.key] = row
                self.closed.move_to_end(row.key)
            else:
                self.closed.pop(row.key, None)
        for row in previous:
            if row.key not in live and not row.last_seen:
                self.closed[row.key] = replace(row, state='Closed', last_seen=last_seen, firewall_rule=None)
        while len(self.closed) > self.limit:
            self.closed.popitem(last=False)

    def with_current(self, current, match_rule=None, *, retained=()):
        present = {row.key for row in current}
        archives = {row.key: row for row in retained}
        archives.update(self.closed)
        closed = (row for key, row in reversed(archives.items()) if key not in present)
        if match_rule is not None:
            closed = (replace(row, firewall_rule=match_rule(row)) for row in closed)
        return [*current, *closed]
