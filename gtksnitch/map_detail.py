from pathlib import Path
import sqlite3
import struct


class MapDetail:
    def __init__(self):
        path = Path(__file__).parent / 'assets' / 'map-detail.sqlite3'
        self.db = sqlite3.connect(f'{path.resolve().as_uri()}?mode=ro&immutable=1', uri=True)

    def roads(self, bounds, max_rank):
        west, south, east, north = bounds
        records = self.db.execute('''
            SELECT rank, shape
            FROM road_bounds AS b JOIN roads AS r ON r.id = b.id
            WHERE b.east >= ? AND b.north >= ? AND b.west <= ? AND b.south <= ?
                AND r.rank <= ?
        ''', (west, south, east, north, max_rank))
        for rank, shape in records:
            yield rank, [(lon / 10_000, lat / 10_000) for lon, lat in struct.iter_unpack('<ii', shape)]

    def towns(self, bounds, min_population):
        west, south, east, north = bounds
        return self.db.execute('''
            SELECT population, name, longitude, latitude
            FROM town_bounds AS b JOIN towns AS t ON t.id = b.id
            WHERE b.east >= ? AND b.north >= ? AND b.west <= ? AND b.south <= ?
                AND t.population >= ?
            ORDER BY t.population DESC, t.id
            LIMIT 500
        ''', (west, south, east, north, min_population)).fetchall()
