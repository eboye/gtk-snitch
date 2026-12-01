"""Install a local DB-IP City Lite or ASN Lite database for GTKSnitch."""

import argparse

from gtksnitch.live import asn_database_path, database_path
from gtksnitch.reference_data import install_geoip


def install(*, asn=False):
    target = asn_database_path() if asn else database_path()
    return install_geoip(target, asn=asn)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--asn', action='store_true', help='Install network organization data')
    arguments = parser.parse_args()
    release, target = install(asn=arguments.asn)
    edition = 'ASN' if arguments.asn else 'City'
    print(f'Installed DB-IP {edition} Lite {release} at {target}')
