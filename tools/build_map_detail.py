"""Build the offline road and town layers from Natural Earth and GeoNames."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
import struct
from zipfile import ZipFile

import shapefile


SCHEMA = '''
CREATE TABLE roads (id INTEGER PRIMARY KEY, rank INTEGER NOT NULL, shape BLOB NOT NULL);
CREATE VIRTUAL TABLE road_bounds USING rtree(id, west, east, south, north);

CREATE TABLE towns (id INTEGER PRIMARY KEY, name TEXT NOT NULL, longitude REAL NOT NULL,
                    latitude REAL NOT NULL, population INTEGER NOT NULL);
CREATE VIRTUAL TABLE town_bounds USING rtree(id, west, east, south, north);
'''


def import_roads(db, shapefile_path):
    with shapefile.Reader(str(shapefile_path), encodingErrors='replace') as source:
        for item in source.iterShapeRecords(fields=['scalerank', 'type']):
            rank, road_type = item.record
            if road_type in ('Ferry Route', 'Ferry, seasonal', 'Track'):
                continue
            stops = [*item.shape.parts, len(item.shape.points)]
            for start, stop in zip(stops, stops[1:]):
                points = item.shape.points[start:stop]
                if len(points) < 2:
                    continue
                lon, lat = zip(*points)
                integers = [round(value * 10_000) for point in points for value in point]
                geometry = struct.pack(f'<{len(integers)}i', *integers)
                road_id = db.execute('INSERT INTO roads(rank, shape) VALUES (?, ?)', (rank, geometry)).lastrowid
                db.execute('INSERT INTO road_bounds VALUES (?, ?, ?, ?, ?)',
                           (road_id, min(lon), max(lon), min(lat), max(lat)))


def import_towns(db, geonames_path):
    with ZipFile(geonames_path) as source, source.open('cities1000.txt') as records:
        for line in records:
            fields = line.decode('utf-8').rstrip('\r\n').split('\t')
            geonames_id, name, _, _, latitude, longitude, _, feature = fields[:8]
            population = int(fields[14] or '0')
            if population < 1000 or feature in ('PPLX', 'PPLQ', 'PPLH', 'PPLW'):
                continue
            db.execute('INSERT INTO towns VALUES (?, ?, ?, ?, ?)',
                       (geonames_id, name, longitude, latitude, population))
            db.execute('INSERT INTO town_bounds VALUES (?, ?, ?, ?, ?)',
                       (geonames_id, longitude, longitude, latitude, latitude))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roads', type=Path, help='Path to the unpacked Natural Earth roads shapefile')
    parser.add_argument('towns', type=Path, help='Path to the GeoNames cities1000.zip archive')
    parser.add_argument('output', type=Path, help='Path for the new SQLite file')
    args = parser.parse_args()

    with args.output.open('xb'):
        pass
    with closing(sqlite3.connect(args.output)) as db:
        db.executescript(SCHEMA)
        with db:
            import_roads(db, args.roads)
            import_towns(db, args.towns)
        db.execute('VACUUM')


if __name__ == '__main__':
    main()
