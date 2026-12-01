"""Native session service for live socket snapshots, traces and firewall operations."""

import json
import os
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from threading import Lock

from gi.repository import Gio, GLib

try:
    from gi.repository import GLibUnix
except ImportError:
    GLibUnix = None

from .application_icons import installed_app_icons
from .capture import ConnectionCapture
from .connection_explanations import desktop_metadata
from .connection_privacy import EndpointSharing, visible_connections
from .encrypted_dns import EncryptedDNS
from .firewall import (
    MAX_BACKUP_BYTES,
    MAX_BULK_RULES,
    FirewallError,
    FirewallRules,
    Rule,
)
from .flatpak_icons import exported_app_icons
from .host_client import HOST_NAME, HOST_PATH
from .live import read_sockets
from .opensnitch import OpenSnitch
from .packet_capture import PacketCaptures
from .processes import ProcessResolver
from .route_trace import read_trace
from .setup import install_setup_tool, open_setup_terminal, read_setup_status
from .vpn_routes import VPNRoutes
from .wifi_profiles import WifiProfileMonitor

INTERFACE = Gio.DBusNodeInfo.new_for_xml(f"""
<node>
  <interface name="{HOST_NAME}">
    <method name="Snapshot"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithDestinations"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithBlockedAttempts"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithReviewDecisions"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithTrafficEvents"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithProcessParents"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithParentExecutables"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithProcessTrees"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithProcessTreeExecutables"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithProcessTreeArguments"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithSharedEndpoints"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithVPNRoutes"><arg type="s" direction="out"/></method>
    <method name="SnapshotWithSharedVPNRoutes"><arg type="s" direction="out"/></method>
    <method name="ReadEndpointSharing"><arg type="s" direction="out"/></method>
    <method name="SetEndpointSharing"><arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="AppIcons"><arg type="s" direction="out"/></method>
    <method name="ExportedAppIcons"><arg type="as" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadConnectionMetadata"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="Trace"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadSetupStatus"><arg type="s" direction="out"/></method>
    <method name="OpenSetupTerminal"><arg type="s" direction="out"/></method>
    <method name="InstallSetupTool"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="AvailableBackends"><arg type="s" direction="out"/></method>
    <method name="ReadRules"><arg type="s" direction="out"/></method>
    <method name="ReadRulesWithUsage"><arg type="s" direction="out"/></method>
    <method name="ReadFirewallPolicy"><arg type="s" direction="out"/></method>
    <method name="ReadExtendedFirewallPolicy"><arg type="s" direction="out"/></method>
    <method name="ReviewAppHash"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="ReviewWatchedAppHash"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ApproveAppHash"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReplaceAppHash"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ListAppHashes"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="RevokeAppHash"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="SetAppHashWatch"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="SetProfileMode"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="ConfigureRuleGroup"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadDNSSettings"><arg type="s" direction="out"/></method>
    <method name="VerifyDirectDNS"><arg type="s" direction="out"/></method>
    <method name="ConfigureDirectDNS"><arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ConfigureDNSWithTransport"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ConfigureDNSWithFallbackTransport"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ConfigureProfileDNS"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ApplyProfileDNS"><arg type="s" direction="out"/></method>
    <method name="ConfigureDNS"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="TestDNS"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ClearDNSDiagnostics"><arg type="s" direction="out"/></method>
    <method name="ReadDNSStatistics"><arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="StartDNSMonitor"><arg type="s" direction="out"/></method>
    <method name="PollDNSMonitor"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="StopDNSMonitor"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ExportSelectedRules"><arg type="as" direction="in"/><arg type="s" direction="out"/></method>
    <method name="PreviewRuleImport"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ImportSelectedRules"><arg type="s" direction="in"/><arg type="as" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="ExportRuleGroup"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="PreviewRuleSubscription"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ApplyRuleSubscription"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="as" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="StopRuleSubscription"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ExportFirewallBackup"><arg type="s" direction="out"/></method>
    <method name="ReadFirewallUndoBackup"><arg type="s" direction="out"/></method>
    <method name="PreviewFirewallBackup"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RestoreFirewallBackup"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadWifiProfiles"><arg type="s" direction="out"/></method>
    <method name="ReadKnownNetworks"><arg type="s" direction="out"/></method>
    <method name="AssignKnownNetwork"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="ConfigureWifiProfiles"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="CreateProfile"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RenameProfile"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="DeleteProfile"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ActivateProfile"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="MoveRuleToProfile"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="PollConnectionPrompt"><arg type="s" direction="out"/></method>
    <method name="PollConnectionMode"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="AnswerConnectionPrompt"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="AnswerConnectionPromptWithDuration"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="AnswerConnectionPromptWithScope"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="AnswerConnectionPromptWithProfile"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="ChangeRule"><arg type="s" direction="in"/><arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="UpdateRule"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="BulkUpdateRules"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RemoveRedundantRule"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RemoveStaleRule"><arg type="s" direction="in"/><arg type="d" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="RemoveAllRedundantRules"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RemoveAllStaleRules"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadInsightsUndo"><arg type="s" direction="out"/></method>
    <method name="UndoInsightsRemoval"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="UndoSelectedInsightsRemoval"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="UndoRuleFromInsightsRemoval"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RestoreInsightsSelection"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="as" direction="in"/><arg type="s" direction="out"/></method>
    <method name="RestoreInsightsSelections"><arg type="a(ssas)" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ChangeBlocklist"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadBlocklistEntries"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="u" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadCombinedBlocklistEntries"><arg type="s" direction="in"/>
      <arg type="u" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ReadFilteredBlocklistEntries"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="u" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ApproveBlocklistHostname"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="SetBlocklistHostnameDisabled"><arg type="s" direction="in"/>
      <arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="EnableRules"><arg type="b" direction="in"/><arg type="s" direction="out"/></method>
    <method name="TakeRuleNotifications"><arg type="s" direction="out"/></method>
    <method name="PauseRulesForFiveMinutes"><arg type="s" direction="out"/></method>
    <method name="StartPacketCapture"><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="u" direction="in"/><arg type="s" direction="in"/><arg type="u" direction="in"/>
      <arg type="s" direction="out"/></method>
    <method name="PollPacketCapture"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="CancelPacketCapture"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="ResetRules"><arg type="s" direction="out"/></method>
  </interface>
</node>
""")


class HostService:
    def __init__(self, firewall):
        self.firewall = firewall
        self.wifi_profiles = WifiProfileMonitor(firewall)
        self.resolver = ProcessResolver()
        self.capture = ConnectionCapture()
        self.vpn_routes = VPNRoutes()
        self.endpoint_sharing = EndpointSharing()
        self.encrypted_dns = EncryptedDNS(profile_policy=firewall.read_policy)
        firewall.profile_dns = self.encrypted_dns
        self.snapshot_lock = Lock()
        self.packet_captures = PacketCaptures(connections=lambda: self.snapshot(include_capture=True))
        self.workers = ThreadPoolExecutor(max_workers=4, thread_name_prefix='gtksnitch-host')
        self.prompt_poller = ThreadPoolExecutor(max_workers=1, thread_name_prefix='gtksnitch-host-prompt')
        self.methods = {
            'Snapshot': self.snapshot, 'AppIcons': installed_app_icons, 'Trace': read_trace,
            'SnapshotWithDestinations': lambda: self.snapshot(include_destinations=True),
            'SnapshotWithBlockedAttempts': lambda: self.snapshot(include_destinations=True, include_blocked=True),
            'SnapshotWithReviewDecisions': lambda: self.snapshot(
                include_destinations=True, include_blocked=True, include_review=True,
            ),
            'SnapshotWithTrafficEvents': lambda: self.snapshot(
                include_destinations=True, include_blocked=True, include_review=True, include_capture=True,
            ),
            'SnapshotWithProcessParents': lambda: self.snapshot(
                include_destinations=True, include_blocked=True, include_review=True, include_capture=True,
                include_parents=True,
            ),
            'SnapshotWithParentExecutables': lambda: self.snapshot(
                include_destinations=True, include_blocked=True, include_review=True, include_capture=True,
                include_parents=True, include_parent_executables=True,
            ),
            'SnapshotWithProcessTrees': lambda: self.snapshot(
                include_destinations=True, include_blocked=True, include_review=True, include_capture=True,
                include_parents=True, include_parent_executables=True, include_process_trees=True,
            ),
            'SnapshotWithProcessTreeExecutables': lambda: self.snapshot(
                include_destinations=True, include_blocked=True, include_review=True, include_capture=True,
                include_parents=True, include_parent_executables=True, include_process_trees=True,
                include_tree_executables=True,
            ),
            'SnapshotWithProcessTreeArguments': self.detailed_snapshot,
            'SnapshotWithSharedEndpoints': lambda: self.detailed_snapshot(include_shared=True),
            'SnapshotWithVPNRoutes': lambda: self.detailed_snapshot(include_vpn_routes=True),
            'SnapshotWithSharedVPNRoutes': lambda: self.detailed_snapshot(include_shared=True, include_vpn_routes=True),
            'ReadEndpointSharing': lambda: self.endpoint_sharing.allows(os.getuid()),
            'SetEndpointSharing': self.endpoint_sharing.set_enabled,
            'ExportedAppIcons': exported_app_icons,
            'ReadConnectionMetadata': self.read_connection_metadata,
            'ReadSetupStatus': lambda: read_setup_status(firewall),
            'OpenSetupTerminal': open_setup_terminal,
            'InstallSetupTool': install_setup_tool,
            'AvailableBackends': firewall.available_backends,
            'ReadRules': self.read_rules, 'ReadRulesWithUsage': self.read_rules_with_usage,
            'ReadFirewallPolicy': self.read_firewall_policy, 'CreateProfile': firewall.create_profile,
            'ReadExtendedFirewallPolicy': self.read_extended_firewall_policy,
            'ReviewAppHash': firewall.review_app_hash, 'ApproveAppHash': firewall.approve_app_hash,
            'ReplaceAppHash': firewall.approve_app_hash,
            'ReviewWatchedAppHash': firewall.review_watched_app_hash,
            'ListAppHashes': firewall.list_app_hashes, 'RevokeAppHash': firewall.revoke_app_hash,
            'SetAppHashWatch': firewall.set_app_hash_watch,
            'SetProfileMode': firewall.set_profile_mode, 'ConfigureRuleGroup': firewall.configure_rule_group,
            'ReadDNSSettings': self.encrypted_dns.read_dns_settings,
            'VerifyDirectDNS': self.encrypted_dns.verify_direct_dns,
            'ConfigureDirectDNS': self.encrypted_dns.configure_direct_dns,
            'ConfigureDNSWithTransport': lambda payload: self.encrypted_dns.configure_dns(json.loads(payload)),
            'ConfigureDNSWithFallbackTransport': lambda payload: self.encrypted_dns.configure_dns(json.loads(payload)),
            'ConfigureProfileDNS': lambda payload: self.encrypted_dns.configure_profile_dns(*json.loads(payload)),
            'ApplyProfileDNS': self.encrypted_dns.sync_profile_dns,
            'ConfigureDNS': lambda payload: self.encrypted_dns.configure_dns(json.loads(payload)),
            'TestDNS': self.encrypted_dns.test_dns,
            'ClearDNSDiagnostics': self.encrypted_dns.clear_dns_diagnostics,
            'ReadDNSStatistics': lambda authenticated: self.encrypted_dns.read_dns_statistics(authenticated=authenticated),
            'StartDNSMonitor': lambda: self.encrypted_dns.start_dns_monitor(),
            'PollDNSMonitor': lambda session: self.encrypted_dns.poll_dns_monitor(session),
            'StopDNSMonitor': lambda session: self.encrypted_dns.stop_dns_monitor(session),
            'ExportSelectedRules': firewall.export_selected_rules,
            'PreviewRuleImport': firewall.preview_rule_import,
            'ImportSelectedRules': firewall.import_selected_rules,
            'ExportRuleGroup': firewall.export_rule_group,
            'PreviewRuleSubscription': firewall.preview_rule_subscription,
            'ApplyRuleSubscription': firewall.apply_rule_subscription,
            'StopRuleSubscription': firewall.stop_rule_subscription,
            'ExportFirewallBackup': firewall.export_backup, 'ReadFirewallUndoBackup': firewall.read_undo_backup,
            'PreviewFirewallBackup': firewall.preview_backup, 'RestoreFirewallBackup': firewall.restore_backup,
            'ReadWifiProfiles': self.wifi_profiles.read_wifi_profiles,
            'ReadKnownNetworks': self.wifi_profiles.read_known_networks,
            'AssignKnownNetwork': self.wifi_profiles.assign_known_network,
            'ConfigureWifiProfiles': self.configure_wifi_profiles,
            'RenameProfile': firewall.rename_profile, 'DeleteProfile': firewall.delete_profile,
            'ActivateProfile': firewall.set_active_profile,
            'MoveRuleToProfile': lambda identifier, profile: firewall.move_rule(identifier, profile).to_record(),
            'ChangeRule': self.change_rule, 'UpdateRule': self.update_rule, 'EnableRules': firewall.set_enabled,
            'BulkUpdateRules': self.bulk_update_rules, 'RemoveRedundantRule': self.remove_redundant_rule,
            'RemoveStaleRule': self.remove_stale_rule,
            'RemoveAllRedundantRules': firewall.remove_all_redundant_rules,
            'RemoveAllStaleRules': firewall.remove_all_stale_rules,
            'ReadInsightsUndo': firewall.insights_undo_info, 'UndoInsightsRemoval': firewall.undo_insights_removal,
            'UndoSelectedInsightsRemoval': firewall.undo_insights_removal,
            'UndoRuleFromInsightsRemoval': firewall.undo_insights_removal,
            'RestoreInsightsSelection': firewall.restore_insights_selection,
            'RestoreInsightsSelections': firewall.restore_insights_selections,
            'PollConnectionPrompt': firewall.poll_connection_prompt,
            'PollConnectionMode': firewall.poll_connection_mode,
            'TakeRuleNotifications': firewall.take_rule_notifications,
            'PauseRulesForFiveMinutes': firewall.pause_rules_for_five_minutes,
            'StartPacketCapture': self.packet_captures.start,
            'PollPacketCapture': self.packet_captures.poll,
            'CancelPacketCapture': self.packet_captures.cancel,
            'AnswerConnectionPrompt': lambda identifier, action, remember: firewall.answer_connection_prompt(
                identifier, action, 'always' if remember else 'once',
            ),
            'AnswerConnectionPromptWithDuration': firewall.answer_connection_prompt,
            'AnswerConnectionPromptWithScope': firewall.answer_connection_prompt,
            'AnswerConnectionPromptWithProfile': firewall.answer_connection_prompt,
            'ResetRules': firewall.reset, 'ChangeBlocklist': self.change_blocklist,
            'ReadBlocklistEntries': firewall.read_blocklist_entries,
            'ReadCombinedBlocklistEntries': firewall.read_combined_blocklist_entries,
            'ReadFilteredBlocklistEntries': lambda identifier, query, offset, entry_filter: (
                firewall.read_blocklist_entries(identifier, query, offset, entry_filter=entry_filter) if identifier else
                firewall.read_combined_blocklist_entries(query, offset, entry_filter=entry_filter)
            ),
            'ApproveBlocklistHostname': firewall.approve_blocklist_hostname,
            'SetBlocklistHostnameDisabled': firewall.set_blocklist_hostname_disabled,
        }

    def detailed_snapshot(self, *, include_shared=False, include_vpn_routes=False):
        return self.snapshot(
            include_destinations=True, include_blocked=True, include_review=True, include_capture=True,
            include_parents=True, include_parent_executables=True, include_process_trees=True,
            include_tree_executables=True, include_tree_arguments=True, include_shared=include_shared,
            include_vpn_routes=include_vpn_routes,
        )

    def snapshot(self, *, include_destinations=False, include_blocked=False, include_review=False,
                 include_capture=False, include_parents=False, include_parent_executables=False,
                 include_process_trees=False, include_tree_executables=False, include_tree_arguments=False,
                 include_shared=False, include_vpn_routes=False):
        with self.snapshot_lock:
            sockets = self.capture.read(self.resolver) if include_capture else read_sockets(self.resolver)
            if include_destinations and self.firewall.opensnitch is not None:
                sockets = self.firewall.opensnitch.destinations.enrich(sockets)
                if include_blocked:
                    sockets.extend(self.firewall.opensnitch.blocked_attempts.snapshot())
                if include_review:
                    sockets.extend(self.firewall.opensnitch.allowed_reviews.snapshot())
            uid = os.getuid()
            sockets = visible_connections(sockets, uid, shared_by=self.endpoint_sharing.allows if include_shared else None)
            if include_vpn_routes:
                sockets = self.vpn_routes.enrich(sockets)
            records = []
            for connection in sockets:
                record = asdict(connection)
                for owner in record['owners']:
                    if not include_tree_arguments:
                        owner.pop('arguments')
                        owner.pop('arguments_truncated')
                    if not include_parents:
                        owner.pop('parent_pid')
                        owner.pop('parent_name')
                    if not include_parent_executables:
                        owner.pop('parent_executable')
                    if not include_process_trees:
                        owner.pop('ancestors')
                        owner.pop('ancestry_complete')
                    elif not include_tree_arguments:
                        fields = ('pid', 'name', 'executable') if include_tree_executables else ('pid', 'name')
                        owner['ancestors'] = tuple(tuple(entry[field] for field in fields)
                                                   for entry in owner['ancestors'])
                for field in ('domain_matches', 'blocklist_keys', 'service', 'service_host', 'first_seen_at'):
                    record.pop(field)  # The desktop app enriches these fields.
                record.pop('vpn_exit')
                if not include_vpn_routes:
                    record.pop('vpn_interface')
                    record.pop('vpn_exit_ip')
                if not include_destinations:
                    record.pop('observed_host')
                if not include_blocked:
                    record.pop('observed_verdict')
                    record.pop('observed_rule')
                if not include_review:
                    record.pop('review_mode')
                if not include_capture:
                    for field in ('direction', 'capture_source', 'captured_at', 'counter_identity',
                                  'interval_sent', 'interval_received'):
                        record.pop(field, None)
                records.append(record)
            return records

    def read_rules(self):
        enabled, rules = self.firewall.read_state()
        return enabled, [rule.to_record() for rule in rules]

    @staticmethod
    def read_connection_metadata(executable, host, ip, port, protocol):
        if (len(executable) > 4096 or len(host) > 253 or len(ip) > 64 or not 0 <= port <= 65535
                or len(protocol) > 16):
            raise ValueError('The connection metadata request is invalid.')
        result = desktop_metadata(executable, host, ip, port, protocol, Gio.AppInfo.get_all())
        return asdict(result) if result else None

    def read_rules_with_usage(self):
        enabled, rules, last_used = self.firewall.read_state_with_usage()
        return enabled, [rule.to_record() for rule in rules], last_used

    def read_firewall_policy(self):
        policy, last_used = self.firewall.read_policy_with_usage()
        return policy.enabled, [rule.to_record() for rule in policy.rules], policy.profiles, policy.active_profile, last_used

    def read_extended_firewall_policy(self):
        policy, last_used = self.firewall.read_policy_with_usage()
        record = policy.to_record()
        record.pop('insights_undo_history', None)
        record['management'] = asdict(policy.management)
        record['recorded_match_counts'] = policy.recorded_match_counts
        return record, last_used

    def change_rule(self, payload, remove):
        if len(payload) > 2 * 1024 * 1024:
            raise ValueError('Rule is too large.')
        return self.firewall.change(Rule(**json.loads(payload)), remove).to_record()

    def update_rule(self, payload):
        if len(payload) > 4 * 1024 * 1024:
            raise ValueError('The rules are too large.')
        expected, replacement = json.loads(payload)
        return self.firewall.update_rule(Rule(**expected), Rule(**replacement)).to_record()

    def bulk_update_rules(self, payload):
        if len(payload.encode('utf-8')) > MAX_BACKUP_BYTES:
            raise ValueError('The rules are too large.')
        expected, enabled, profile = json.loads(payload)
        if not isinstance(expected, list) or len(expected) > MAX_BULK_RULES:
            raise ValueError('Select a valid batch of rules.')
        return self.firewall.bulk_update_rules(
            (Rule(**record) for record in expected), enabled=enabled, profile=profile,
        )

    def remove_redundant_rule(self, payload):
        if len(payload) > 2 * 1024 * 1024:
            raise ValueError('The rules are too large.')
        rule, covering_rule = json.loads(payload)
        self.firewall.remove_redundant_rule(Rule(**rule), Rule(**covering_rule))

    def remove_stale_rule(self, payload, last_match):
        if len(payload) > 2 * 1024 * 1024:
            raise ValueError('Rule is too large.')
        self.firewall.remove_stale_rule(Rule(**json.loads(payload)), last_match)

    def configure_wifi_profiles(self, payload):
        if len(payload) > 256 * 1024:
            raise ValueError('Wi-Fi profile settings are too large.')
        return self.wifi_profiles.configure_wifi_profiles(*json.loads(payload))

    def change_blocklist(self, payload):
        if len(payload) > 24 * 1024 * 1024:
            raise ValueError('The blocklist is too large.')
        return self.firewall.change_blocklist(*json.loads(payload))

    def register(self, bus, _name):
        bus.register_object(HOST_PATH, INTERFACE.interfaces[0], self.dispatch, None, None)

    def dispatch(self, _bus, _sender, _path, _interface, method, parameters, invocation):
        def reply(future):
            try:
                result = json.dumps(future.result(), ensure_ascii=True)
            except (FirewallError, OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
                invocation.return_dbus_error(f'{HOST_NAME}.Error', str(error))
            else:
                invocation.return_value(GLib.Variant('(s)', (result,)))
            return GLib.SOURCE_REMOVE

        workers = self.prompt_poller if method in ('PollConnectionPrompt', 'PollConnectionMode') else self.workers
        kwargs = {'owner': _sender} if method in ('StartPacketCapture', 'PollPacketCapture', 'CancelPacketCapture') else {}
        future = workers.submit(self.methods[method], *parameters.unpack(), **kwargs)
        future.add_done_callback(lambda complete: GLib.idle_add(reply, complete))


def main():
    bridge = None
    if os.environ.get('GTK_SNITCH_OPENSNITCH') == '1':
        try:
            bridge = OpenSnitch()
        except (FirewallError, ImportError, OSError, RuntimeError) as error:
            print(f'OpenSnitch bridge unavailable: {error}', file=sys.stderr)
    service = HostService(FirewallRules(bridge))
    pause_stop = service.firewall.start_pause_scheduler()
    loop = GLib.MainLoop()
    signal_add = GLibUnix.signal_add if GLibUnix else GLib.unix_signal_add
    signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, loop.quit)
    owner = Gio.bus_own_name(Gio.BusType.SESSION, HOST_NAME, Gio.BusNameOwnerFlags.NONE,
                            service.register, None, lambda *_: loop.quit())
    try:
        service.workers.submit(service.firewall.sync_profile_dns)
        service.wifi_profiles.start()
        loop.run()
    finally:
        pause_stop.set()
        service.packet_captures.close()
        try:
            service.firewall.resume_paused_rules(force=True)
        except (FirewallError, OSError) as error:
            print(f'Could not resume paused GTKSnitch rules: {error}', file=sys.stderr)
        service.encrypted_dns.close_dns_monitors()
        service.wifi_profiles.close()
        Gio.bus_unown_name(owner)
        service.workers.shutdown(cancel_futures=True)
        service.prompt_poller.shutdown(cancel_futures=True)
        service.capture.close()
        service.vpn_routes.close()
        if bridge is not None:
            bridge.close()


if __name__ == '__main__':
    main()
