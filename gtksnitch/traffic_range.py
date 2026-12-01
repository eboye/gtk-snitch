from collections import Counter, defaultdict
from csv import writer
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from .connection_groups import destination_group
from .connections import Connection
from .live import TrafficBucket, sum_traffic

TRAFFIC_CSV_FIELDS = ('range_start_utc', 'range_end_utc', 'application', 'destination', 'ip', 'port', 'protocol',
                      'direction', 'state', 'verdict', 'uploaded_bytes', 'downloaded_bytes')


def csv_timestamp(timestamp):
    return datetime.fromtimestamp(timestamp, UTC).isoformat().replace('+00:00', 'Z')


def spreadsheet_text(value):
    # Process names and hostnames originate outside GTKSnitch.
    if value.startswith(('\t', '\r', '\n')) or value.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + value
    return value


def traffic_csv_row(start, end, row, recorded, counts):
    return (start, end, spreadsheet_text(row.app), spreadsheet_text(row.destination), row.ip, row.port, row.protocol,
            recorded.direction, recorded.status, recorded.observed_verdict, *counts)


@dataclass(frozen=True)
class TrafficPeak:
    rate: float
    sampled_at: int
    started_at: float
    ended_at: float
    archived: bool


@dataclass(frozen=True)
class TrafficRange:
    start: float
    end: float
    connections: dict[str, tuple[Connection, float]]
    activity: dict[str, tuple[int, int]]
    transferred: dict[str, tuple[int, int]]
    samples: tuple[TrafficBucket, ...]

    @classmethod
    def capture(cls, history, first, last, *, reports=None):
        start, end = history[first].started_at, history[last].ended_at
        samples = tuple(history[first:last + 1])
        matches = {}
        transferred = {}
        for bucket in samples:
            for row in bucket.events:
                if not row.event_time:
                    matches[row.key] = row, bucket.ended_at
            for row in bucket.rows:
                up, down = bucket.deltas[row.key]
                if up or down:
                    matches[row.key] = row, bucket.ended_at
                    previous_up, previous_down = transferred.get(row.key, (0, 0))
                    transferred[row.key] = (previous_up + up, previous_down + down)
        # A kernel or daemon event may be collected in the following sample.
        for bucket in history if reports is None else reports:
            for row in bucket.events:
                timestamp = row.event_time
                if (timestamp and start < timestamp <= end
                        and (row.key not in matches or matches[row.key][0].event_time < timestamp)):
                    matches[row.key] = row, timestamp
        activity = {key: (int(up > 0), int(down > 0)) for key, (up, down) in transferred.items()}
        return cls(start, end, matches, activity, transferred, samples)

    def totals(self, rows):
        keys = {row.key for row in rows}
        return sum_traffic(self.transferred[key] for key in keys if key in self.transferred)

    def write_csv(self, rows, output):
        csv = writer(output)
        csv.writerow(TRAFFIC_CSV_FIELDS)
        start = csv_timestamp(self.start)
        end = csv_timestamp(self.end)
        seen = set()
        for row in rows:
            if row.key in seen or row.key not in self.connections:
                continue
            seen.add(row.key)
            recorded, _ = self.connections[row.key]
            csv.writerow(traffic_csv_row(start, end, row, recorded, self.transferred.get(row.key, (None, None))))

    def peak_rates(self, rows) -> tuple[TrafficPeak, TrafficPeak] | None:
        keys = {row.key for row in rows}
        peak_upload = peak_download = None
        for sample in self.samples:
            elapsed = sample.ended_at - sample.started_at
            if elapsed <= 0:
                continue
            totals = sum_traffic(sample.deltas[key] for key in keys & sample.deltas.keys())
            if totals is None:
                continue
            upload, download = totals
            upload_rate, download_rate = upload / elapsed, download / elapsed
            if peak_upload is None or upload_rate > peak_upload.rate:
                peak_upload = TrafficPeak(upload_rate, sample.sampled_at, sample.started_at, sample.ended_at,
                                          sample.archived)
            if peak_download is None or download_rate > peak_download.rate:
                peak_download = TrafficPeak(download_rate, sample.sampled_at, sample.started_at, sample.ended_at,
                                            sample.archived)
        return (peak_upload, peak_download) if peak_upload is not None else None

    def destination_totals(self, connection, rows):
        def destination_key(row):
            hostname = row.service_host or row.observed_host or row.host
            return hostname.rstrip('.').casefold() or row.endpoint

        destination = destination_key(connection)
        return self.totals(row for row in rows if destination_key(row) == destination)

    def peak_contributors(self, peak, direction, rows):
        sample = next((sample for sample in self.samples if sample.sampled_at == peak.sampled_at), None)
        if sample is None:
            return []
        domains = defaultdict(Counter)
        for key, row in {row.key: row for row in rows}.items():
            sent, received = sample.deltas.get(key, (0, 0))
            count = sent if direction == 0 else received
            if count:
                domain, host = destination_group(row)
                domains[row.app][host if domain == 'No hostname' else domain] += count
        ranked = [(app, sum(counts.values()), counts.most_common()) for app, counts in domains.items()]
        return sorted(ranked, key=lambda item: (-item[1], item[0].casefold()))

    def entries(self, current):
        # Preserve the normal ledger ordering and use saved rows if the live history
        # has rolled past the range. Denials keep the verdict and time from that range.
        saved = dict(self.connections)
        rows = []
        for row in current:
            if match := saved.pop(row.key, None):
                recorded, _ = match
                rows.append(recorded if recorded.observed_verdict else row)
        rows.extend(row if row.observed_verdict else replace(row, state='Closed', last_seen=seen, firewall_rule=None)
                    for row, seen in saved.values())
        return rows
