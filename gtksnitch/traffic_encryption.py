from secrets import token_bytes
from struct import pack
from threading import Timer

import gi
from gi.repository import Gio, GLib


class TrafficEncryptionError(OSError):
    pass


def history_key(*, create):
    try:
        gi.require_version('Secret', '1')
        from gi.repository import Secret
    except (ImportError, ValueError) as error:
        raise TrafficEncryptionError('Install libsecret and its Secret-1 typelib to save traffic history.') from error

    schema = Secret.Schema.new('io.github.gtksnitch.Monitor.TrafficHistory', Secret.SchemaFlags.NONE, {
        'purpose': Secret.SchemaAttributeType.STRING,
    })
    attributes = {'purpose': 'traffic-history-aes-v1'}
    cancellable = Gio.Cancellable()
    timeout = Timer(10, cancellable.cancel)
    timeout.daemon = True
    timeout.start()
    try:
        saved = Secret.password_lookup_sync(schema, attributes, cancellable)
        if saved is None:
            if not create:
                raise TrafficEncryptionError('The key for this traffic history is missing from the desktop keyring.')
            key = token_bytes(32)
            if not Secret.password_store_sync(schema, attributes, Secret.COLLECTION_DEFAULT,
                                              'GTKSnitch traffic history', key.hex(), cancellable):
                raise TrafficEncryptionError('The desktop keyring could not save the traffic history key.')
            return key
    except GLib.Error as error:
        raise TrafficEncryptionError('Unlock the desktop keyring or check that its Secret portal is available.') from error
    finally:
        timeout.cancel()
    try:
        return bytes.fromhex(saved)
    except ValueError as error:
        raise TrafficEncryptionError('The desktop keyring contains an invalid traffic history key.') from error


class HistoryCipher:
    proof_context = b'GTKSnitch history key v1'

    def __init__(self, key):
        if len(key) != 32:
            raise TrafficEncryptionError('The desktop keyring contains an invalid traffic history key.')
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as error:
            raise TrafficEncryptionError('Install the Python cryptography package to save traffic history.') from error
        self.cipher = AESGCM(key)
        self.invalid_tag = InvalidTag

    def encrypt(self, data, context):
        nonce = token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, data, context)

    def decrypt(self, payload, context):
        try:
            return self.cipher.decrypt(payload[:12], payload[12:], context)
        except (self.invalid_tag, TypeError, ValueError) as error:
            raise TrafficEncryptionError('Traffic history could not be authenticated with its saved key.') from error

    @staticmethod
    def sample_context(ended_at, boot, records, resolution):
        return b'GTKSnitch history sample v1\0' + pack('>dqq', ended_at, records, resolution) + boot.encode()
