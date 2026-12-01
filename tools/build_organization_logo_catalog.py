"""Build the offline organization icon catalogue from a Simple Icons npm archive."""

import argparse
import gzip
import json
from pathlib import Path
import re
import tarfile
from urllib.parse import urlsplit
import xml.etree.ElementTree as ElementTree


OUTPUT = (Path(__file__).resolve().parents[1] / 'gtksnitch/assets/organization-logos/simple-icons.json.gz')
SVG = '{http://www.w3.org/2000/svg}'


def brand_domains(entry):
    brand = entry['slug'].replace('-', '')
    domains = set()
    for url in (entry.get('source', ''), entry.get('guidelines', '')):
        host = urlsplit(url).hostname
        if not host:
            continue
        labels = host.split('.')
        for index, label in enumerate(labels[:-1]):
            if label.replace('-', '') == brand:
                domains.add('.'.join(labels[index:]))
                break
    return sorted(domains)


def build_catalog(source, destination):
    records = []
    with tarfile.open(source, 'r:gz') as archive:
        with archive.extractfile('package/data/simple-icons.json') as metadata:
            entries = json.load(metadata)
        for entry in entries:
            license_info = entry.get('license')
            if license_info and license_info.get('type') != 'CC0-1.0':
                continue
            color = entry['hex']
            if not re.fullmatch('[0-9A-Fa-f]{6}', color):
                continue
            with archive.extractfile(f'package/icons/{entry["slug"]}.svg') as artwork:
                icon = ElementTree.parse(artwork).getroot()
            path = icon.find(f'{SVG}path')
            if path is not None and path.get('d'):
                records.append((entry['title'], color, path.get('d'), brand_domains(entry)))

    data = json.dumps(records, ensure_ascii=False, separators=(',', ':')).encode()
    destination.write_bytes(gzip.compress(data, mtime=0))
    return len(records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path, help='Simple Icons npm package archive')
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args()
    print(f'Wrote {build_catalog(args.archive, args.output)} brands to {args.output}')
