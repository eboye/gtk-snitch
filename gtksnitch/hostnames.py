import re


HOST_NAME = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')


def normalized_host(value):
    host = value.removesuffix('.').lower()
    if len(host) > 253:
        return ''
    if not host.isascii():
        try:
            host = host.encode('idna').decode('ascii')
        except UnicodeError:
            return ''
    return host if len(host) <= 253 and HOST_NAME.fullmatch(host) else ''
