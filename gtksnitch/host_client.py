"""Client for the native helper used by the Flatpak."""

import json
import os
from base64 import b64decode
from dataclasses import replace

from gi.repository import Gio, GLib

from .connection_explanations import (
    DesktopConnectionMetadata,
    desktop_metadata_arguments,
)
from .connection_privacy import visible_connections
from .connections import Connection, ProcessOwner
from .firewall import FirewallError, FirewallRules, FirewallState, Rule
from .managed_controls import ManagedControls

HOST_NAME = 'io.github.gtksnitch.Host'
HOST_PATH = '/io/github/gtksnitch/Host'


class UnsupportedHostMethod(FirewallError):
    pass


class HostClient:
    snapshot_methods = ('SnapshotWithProcessTreeArguments', 'SnapshotWithProcessTreeExecutables',
                        'SnapshotWithProcessTrees',
                        'SnapshotWithParentExecutables', 'SnapshotWithProcessParents',
                        'SnapshotWithTrafficEvents',
                        'SnapshotWithReviewDecisions',
                        'SnapshotWithBlockedAttempts',
                        'SnapshotWithDestinations', 'Snapshot')
    snapshot_method = snapshot_methods[0]
    rules_with_usage = True
    profiles_available = True
    extended_policy_available = True
    policy_cache = None

    def call(self, method, signature='()', args=(), timeout=8000):
        try:
            bus = Gio.bus_get_sync(Gio.BusType.SESSION)
            reply = bus.call_sync(HOST_NAME, HOST_PATH, HOST_NAME, method, GLib.Variant(signature, args),
                                  GLib.VariantType.new('(s)'), Gio.DBusCallFlags.NONE, timeout)
            return json.loads(reply.unpack()[0])
        except GLib.Error as error:
            remote_name = Gio.DBusError.get_remote_error(error)
            if remote_name in ('org.freedesktop.DBus.Error.ServiceUnknown', 'org.freedesktop.DBus.Error.NameHasNoOwner'):
                raise FirewallError('Install the GTKSnitch host helper to access Linux sockets and firewall rules.') from error
            Gio.DBusError.strip_remote_error(error)
            if remote_name == 'org.freedesktop.DBus.Error.UnknownMethod':
                raise UnsupportedHostMethod(error.message) from error
            message = error.message.removeprefix(f'GDBus.Error:{HOST_NAME}.Error: ')
            raise FirewallError(message) from error

    def snapshot(self, *, include_shared=False, include_vpn_routes=False):
        methods = self.snapshot_methods[self.snapshot_methods.index(self.snapshot_method):]
        if include_shared:
            methods = ('SnapshotWithSharedEndpoints', *methods)
        if include_vpn_routes:
            method = 'SnapshotWithSharedVPNRoutes' if include_shared else 'SnapshotWithVPNRoutes'
            methods = (method, *methods)
        try:
            for method in methods:
                try:
                    rows = self.call(method)
                except UnsupportedHostMethod:
                    if method == self.snapshot_methods[-1]:
                        raise
                else:
                    if method in self.snapshot_methods:
                        self.snapshot_method = method
                    break
            connections = [
                Connection(**{**row, 'owners': tuple(ProcessOwner.from_record(owner) for owner in row['owners'])})
                for row in rows
            ]
            if method in ('SnapshotWithSharedEndpoints', 'SnapshotWithSharedVPNRoutes'):
                return connections
            return visible_connections(connections, os.getuid())
        except FirewallError as error:
            raise OSError(str(error)) from error

    def read_endpoint_sharing(self):
        return self.call('ReadEndpointSharing', timeout=2000)

    def set_endpoint_sharing(self, enabled):
        try:
            self.call('SetEndpointSharing', '(b)', (enabled,), timeout=2000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to share your connection endpoints.') from error

    def application_icons(self):
        return self.call('AppIcons', timeout=2500)

    def exported_app_icons(self, desktop_ids):
        icons = self.call('ExportedAppIcons', '(as)', (desktop_ids,), timeout=2500)
        return {desktop_id: Gio.BytesIcon.new(GLib.Bytes.new(b64decode(icons[desktop_id], validate=True)))
                for desktop_id in desktop_ids if desktop_id in icons}

    def read_connection_metadata(self, connection):
        arguments = desktop_metadata_arguments(connection)
        if arguments is None:
            return None
        try:
            record = self.call('ReadConnectionMetadata', '(sssus)', arguments)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to read installed app declarations.') from error
        return DesktopConnectionMetadata(**record) if record else None

    def trace(self, destination):
        try:
            return self.call('Trace', '(s)', (destination,), timeout=16000)
        except FirewallError as error:
            raise OSError(str(error)) from error

    def read_setup_status(self):
        try:
            return self.call('ReadSetupStatus')
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper from the source checkout.') from error

    def install_setup_tool(self, feature):
        try:
            return self.call('InstallSetupTool', '(s)', (feature,), timeout=2**31 - 1)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to install tools from the wizard.') from error

    def open_setup_terminal(self):
        return self.call('OpenSetupTerminal')

    def available_backends(self):
        return [tuple(entry) for entry in self.call('AvailableBackends', timeout=30000)]

    def read_state(self):
        enabled, rules = self.call('ReadRules', timeout=1500)
        return enabled, [Rule(**rule) for rule in rules]

    def read_state_with_usage(self):
        if self.rules_with_usage:
            try:
                enabled, rules, last_used = self.call('ReadRulesWithUsage', timeout=1500)
                return enabled, [Rule(**rule) for rule in rules], last_used
            except UnsupportedHostMethod:
                self.rules_with_usage = False
        enabled, rules = self.read_state()
        return enabled, rules, {}

    def read_policy_with_usage(self):
        if self.extended_policy_available:
            try:
                policy, last_used = self.call('ReadExtendedFirewallPolicy', timeout=1500)
                controls = ManagedControls(**policy.get('management', {}))
                counts = policy.pop('recorded_match_counts', {})
                policy.pop('management', None)
                # Counts change with traffic. Reuse the validated rules until the policy itself changes.
                cached = self.policy_cache
                if cached is None or cached[0] != policy:
                    cached = self.policy_cache = policy, FirewallRules.decode_policy(policy)
                return replace(cached[1], management=controls, recorded_match_counts=counts), last_used
            except UnsupportedHostMethod:
                self.extended_policy_available = False
        if self.profiles_available:
            try:
                enabled, rules, profiles, active, last_used = self.call('ReadFirewallPolicy', timeout=1500)
                return FirewallState(enabled, tuple(Rule(**rule) for rule in rules), profiles, active), last_used
            except UnsupportedHostMethod:
                self.profiles_available = False
        enabled, rules, last_used = self.read_state_with_usage()
        return FirewallState(enabled, tuple(rules)), last_used

    def create_profile(self, name):
        return self.call('CreateProfile', '(s)', (name,), timeout=2**31 - 1)

    def set_profile_mode(self, identifier, mode):
        return self.call('SetProfileMode', '(ss)', (identifier, mode), timeout=30000)

    def configure_rule_group(self, identifier, name, enabled):
        return self.call('ConfigureRuleGroup', '(ssb)', (identifier, name, enabled), timeout=2**31 - 1)

    def read_dns_settings(self):
        return self.call('ReadDNSSettings', timeout=15000)

    def verify_direct_dns(self):
        try:
            return self.call('VerifyDirectDNS', timeout=2**31 - 1)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to verify direct DNS filtering.') from error

    def configure_direct_dns(self, enabled):
        try:
            return self.call('ConfigureDirectDNS', '(b)', (enabled,), timeout=2**31 - 1)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to configure direct DNS filtering.') from error

    def configure_profile_dns(self, profile, mode, settings):
        return self.call('ConfigureProfileDNS', '(s)', (json.dumps((profile, mode, settings)),), timeout=2**31 - 1)

    def sync_profile_dns(self):
        return self.call('ApplyProfileDNS', timeout=2**31 - 1)

    def configure_dns(self, settings):
        method = 'ConfigureDNS'
        if settings:
            if settings.get('fallback_transport'):
                method = 'ConfigureDNSWithFallbackTransport'
            elif settings.get('transport', 'dot') != 'dot':
                method = 'ConfigureDNSWithTransport'
        try:
            return self.call(method, '(s)', (json.dumps(settings),), timeout=2**31 - 1)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to configure this DNS transport.') from error

    def test_dns(self, name):
        return self.call('TestDNS', '(s)', (name,), timeout=30000)

    def clear_dns_diagnostics(self):
        return self.call('ClearDNSDiagnostics')

    def read_dns_statistics(self, authenticated=False):
        return self.call('ReadDNSStatistics', '(b)', (authenticated,), timeout=130000 if authenticated else 12000)

    def start_dns_monitor(self):
        return self.call('StartDNSMonitor')

    def poll_dns_monitor(self, session):
        return self.call('PollDNSMonitor', '(s)', (session,))

    def stop_dns_monitor(self, session):
        return self.call('StopDNSMonitor', '(s)', (session,))

    def export_selected_rules(self, identifiers):
        return self.call('ExportSelectedRules', '(as)', (list(identifiers),))

    def preview_rule_import(self, payload):
        return self.call('PreviewRuleImport', '(s)', (payload,))

    def import_selected_rules(self, payload, identifiers):
        return self.call('ImportSelectedRules', '(sas)', (payload, list(identifiers)), timeout=30000)

    def export_rule_group(self, identifier):
        return self.call('ExportRuleGroup', '(s)', (identifier,))

    def preview_rule_subscription(self, identifier, url, name, payload):
        return self.call('PreviewRuleSubscription', '(ssss)', (identifier, url, name, payload))

    def apply_rule_subscription(self, identifier, url, name, payload, approvals, revision):
        return self.call('ApplyRuleSubscription', '(ssssass)', (identifier, url, name, payload, list(approvals), revision),
                         timeout=2**31 - 1)

    def stop_rule_subscription(self, identifier):
        return self.call('StopRuleSubscription', '(s)', (identifier,))

    def export_backup(self):
        return self.call('ExportFirewallBackup')

    def read_undo_backup(self):
        return self.call('ReadFirewallUndoBackup')

    def preview_backup(self, payload):
        return self.call('PreviewFirewallBackup', '(s)', (payload,), timeout=30000)

    def restore_backup(self, payload):
        return self.call('RestoreFirewallBackup', '(s)', (payload,), timeout=2**31 - 1)

    def read_wifi_profiles(self):
        try:
            return self.call('ReadWifiProfiles')
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to use Wi-Fi profile switching.') from error

    def read_known_networks(self):
        try:
            return self.call('ReadKnownNetworks', timeout=30000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to view known networks.') from error

    def assign_known_network(self, identifier, profile):
        return self.call('AssignKnownNetwork', '(ss)', (identifier, profile))

    def configure_wifi_profiles(self, enabled, fallback, bindings, show_notifications=None):
        arguments = (enabled, fallback, bindings)
        if show_notifications is not None:
            arguments = (*arguments, show_notifications)
        payload = json.dumps(arguments)
        return self.call('ConfigureWifiProfiles', '(s)', (payload,), timeout=2**31 - 1)

    def rename_profile(self, identifier, name):
        return self.call('RenameProfile', '(ss)', (identifier, name), timeout=2**31 - 1)

    def delete_profile(self, identifier):
        return self.call('DeleteProfile', '(s)', (identifier,), timeout=2**31 - 1)

    def set_active_profile(self, identifier):
        return self.call('ActivateProfile', '(s)', (identifier,), timeout=2**31 - 1)

    def move_rule(self, identifier, profile):
        record = self.call('MoveRuleToProfile', '(ss)', (identifier, profile), timeout=2**31 - 1)
        return Rule(**record)

    def poll_connection_prompt(self):
        return self.call('PollConnectionPrompt', timeout=1500)

    def poll_connection_mode(self, mode):
        try:
            return self.call('PollConnectionMode', '(s)', (mode,), timeout=1500)
        except UnsupportedHostMethod as error:
            if mode == 'alert':
                return self.poll_connection_prompt()
            if mode == 'default':
                return {'available': False, 'prompt': None}
            raise FirewallError('Update the GTKSnitch host helper to use silent connection modes.') from error

    def answer_connection_prompt(self, identifier, action, duration, scope='endpoint', profile=''):
        if profile:
            try:
                return self.call('AnswerConnectionPromptWithProfile', '(sssss)',
                                 (identifier, action, duration, scope, profile), timeout=15000)
            except UnsupportedHostMethod as error:
                raise FirewallError('Update the GTKSnitch host helper to save prompt decisions in a profile.') from error
        if scope != 'endpoint':
            try:
                return self.call('AnswerConnectionPromptWithScope', '(ssss)', (identifier, action, duration, scope),
                                 timeout=15000)
            except UnsupportedHostMethod as error:
                raise FirewallError('Update the GTKSnitch host helper to use this rule scope.') from error
        if duration in ('once', 'always'):
            return self.call('AnswerConnectionPrompt', '(ssb)', (identifier, action, duration == 'always'),
                             timeout=15000)
        try:
            return self.call('AnswerConnectionPromptWithDuration', '(sss)', (identifier, action, duration),
                             timeout=15000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to use timed connection decisions.') from error

    def review_app_hash(self, identifier, executable):
        try:
            return self.call('ReviewAppHash', '(ss)', (identifier, executable), timeout=30000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to review executable hashes.') from error

    def review_watched_app_hash(self, identifier):
        try:
            return self.call('ReviewWatchedAppHash', '(s)', (identifier,), timeout=30000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to open hash reviews from notifications.') from error

    def approve_app_hash(self, identifier, executable, expected_digest, old_digest=''):
        try:
            if old_digest:
                return self.call('ReplaceAppHash', '(ssss)', (identifier, executable, expected_digest, old_digest),
                                 timeout=150000)
            return self.call('ApproveAppHash', '(sss)', (identifier, executable, expected_digest), timeout=150000)
        except UnsupportedHostMethod as error:
            if old_digest:
                raise FirewallError('Update the GTKSnitch host helper to approve and revoke hashes together.') from error
            raise FirewallError('Update the GTKSnitch host helper to approve executable hashes.') from error

    def list_app_hashes(self, identifier, executable):
        try:
            return self.call('ListAppHashes', '(ss)', (identifier, executable), timeout=30000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to list approved executable hashes.') from error

    def revoke_app_hash(self, identifier, digest):
        try:
            return self.call('RevokeAppHash', '(ss)', (identifier, digest), timeout=150000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to revoke executable hashes.') from error

    def set_app_hash_watch(self, identifier, executable, enabled):
        try:
            return self.call('SetAppHashWatch', '(ssb)', (identifier, executable, enabled), timeout=15000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to receive hash approval alerts.') from error

    def change(self, rule, remove=False):
        record = self.call('ChangeRule', '(sb)', (json.dumps(rule.to_record()), remove), timeout=2**31 - 1)
        return Rule(**record)

    def update_rule(self, expected, replacement):
        payload = json.dumps((expected.to_record(), replacement.to_record()))
        try:
            record = self.call('UpdateRule', '(s)', (payload,), timeout=2**31 - 1)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to edit or disable individual rules.') from error
        return Rule(**record)

    def bulk_update_rules(self, expected, *, enabled=None, profile=None):
        payload = json.dumps(([rule.to_record() for rule in expected], enabled, profile))
        try:
            return self.call('BulkUpdateRules', '(s)', (payload,), timeout=2**31 - 1)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to bulk edit rules.') from error

    def remove_redundant_rule(self, rule, covering_rule):
        payload = json.dumps((rule.to_record(), covering_rule.to_record()))
        self.call('RemoveRedundantRule', '(s)', (payload,), timeout=2**31 - 1)

    def remove_stale_rule(self, rule, last_match):
        self.call('RemoveStaleRule', '(sd)', (json.dumps(rule.to_record()), last_match), timeout=2**31 - 1)

    def remove_all_redundant_rules(self, expected_signature):
        self.call('RemoveAllRedundantRules', '(s)', (expected_signature,), timeout=2**31 - 1)

    def remove_all_stale_rules(self, expected_signature):
        self.call('RemoveAllStaleRules', '(s)', (expected_signature,), timeout=2**31 - 1)

    def insights_undo_info(self):
        try:
            return self.call('ReadInsightsUndo', timeout=1500)
        except UnsupportedHostMethod:
            return {'count': 0, 'token': ''}

    def undo_insights_removal(self, expected_token, removal_id=None, rule_id=None):
        if rule_id is not None:
            self.call('UndoRuleFromInsightsRemoval', '(sss)', (expected_token, removal_id, rule_id),
                      timeout=2**31 - 1)
        elif removal_id is None:
            self.call('UndoInsightsRemoval', '(s)', (expected_token,), timeout=2**31 - 1)
        else:
            self.call('UndoSelectedInsightsRemoval', '(ss)', (expected_token, removal_id), timeout=2**31 - 1)

    def restore_insights_selection(self, expected_token, removal_id, rule_ids):
        self.call('RestoreInsightsSelection', '(ssas)', (expected_token, removal_id, rule_ids), timeout=2**31 - 1)

    def restore_insights_selections(self, selections):
        self.call('RestoreInsightsSelections', '(a(ssas))', (selections,), timeout=2**31 - 1)

    def change_blocklist(self, key, name, domains, operation):
        payload = json.dumps((key, name, domains, operation), ensure_ascii=True)
        return self.call('ChangeBlocklist', '(s)', (payload,), timeout=30000)

    def read_blocklist_entries(self, identifier, query='', offset=0, *, entry_filter=''):
        if entry_filter:
            return self.read_filtered_blocklist_entries(identifier, query, offset, entry_filter)
        try:
            return self.call('ReadBlocklistEntries', '(ssu)', (identifier, query, offset), timeout=10000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to inspect blocklist entries.') from error

    def read_combined_blocklist_entries(self, query='', offset=0, *, entry_filter=''):
        if entry_filter:
            return self.read_filtered_blocklist_entries('', query, offset, entry_filter)
        try:
            return self.call('ReadCombinedBlocklistEntries', '(su)', (query, offset), timeout=10000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to browse all blocklist entries.') from error

    def set_blocklist_hostname_disabled(self, hostname, disabled):
        try:
            self.call('SetBlocklistHostnameDisabled', '(sb)', (hostname, disabled), timeout=30000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to change blocklist entries.') from error

    def read_filtered_blocklist_entries(self, identifier, query, offset, entry_filter):
        try:
            return self.call('ReadFilteredBlocklistEntries', '(ssus)', (identifier, query, offset, entry_filter),
                             timeout=10000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to filter blocklist entries.') from error

    def approve_blocklist_hostname(self, hostname):
        try:
            self.call('ApproveBlocklistHostname', '(s)', (hostname,), timeout=30000)
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to approve blocklist entries.') from error

    def set_enabled(self, enabled):
        return self.call('EnableRules', '(b)', (enabled,), timeout=2**31 - 1)

    def take_rule_notifications(self):
        return self.call('TakeRuleNotifications')

    def pause_rules_for_five_minutes(self):
        return self.call('PauseRulesForFiveMinutes', timeout=2**31 - 1)

    def start_packet_capture(self, protocol, local_ip, local_port, remote_ip, remote_port):
        try:
            return self.call('StartPacketCapture', '(ssusu)', (protocol, local_ip, local_port, remote_ip, remote_port))
        except UnsupportedHostMethod as error:
            raise FirewallError('Update the GTKSnitch host helper to capture packets.') from error

    def poll_packet_capture(self, identifier):
        return self.call('PollPacketCapture', '(s)', (identifier,))

    def cancel_packet_capture(self, identifier):
        return self.call('CancelPacketCapture', '(s)', (identifier,))

    def reset(self):
        return self.call('ResetRules', timeout=2**31 - 1)
