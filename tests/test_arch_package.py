import gzip
import os
from contextlib import contextmanager, nullcontext
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch import arch_package
from gtksnitch.firewall import Rule

APP = 'org.example.Client'
EXE = '/usr/bin/client'
DIGEST = 'a' * 64
HELPER = '/usr/lib/client/worker'
SERVICE = 'client.service'
CGROUP = f'/system.slice/{SERVICE}'
SCOPE = 'client.scope'
SCOPE_GROUP = f'/system.slice/{SCOPE}'


class SignedArchPackageTests(TestCase):
    def setUp(self):
        self.db = Path(self.enterContext(TemporaryDirectory())) / 'local'
        self.receipt = self.db / 'client-1-1'
        self.receipt.mkdir(parents=True)
        self.enterContext(patch.object(arch_package, 'trusted_path', return_value=True))
        self.enterContext(patch.object(arch_package, 'PACKAGE_DB', self.db))

    def write_receipt(self, *, validation='pgp', name='client', entry=None):
        (self.receipt / 'desc').write_text(f'%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%VALIDATION%\n{validation}\n')
        (self.receipt / 'mtree').write_bytes(gzip.compress(
            (entry if entry is not None else f'/set type=file\n.{EXE} size=9 sha256digest={DIGEST}\n').encode(),
        ))

    def test_signature_receipt_only_verifies_the_exact_regular_executable(self):
        self.write_receipt()
        self.assertEqual(arch_package.package_digest('client', EXE), DIGEST)
        self.assertIsNone(arch_package.package_digest('client', '/usr/bin/other'))
        self.write_receipt(validation='sha256')
        self.assertIsNone(arch_package.package_digest('client', EXE))
        self.write_receipt(name='other')
        self.assertIsNone(arch_package.package_digest('client', EXE))
        self.write_receipt(entry=f'.{EXE} type=link sha256digest={DIGEST}\n')
        self.assertIsNone(arch_package.package_digest('client', EXE))

    def test_package_manifest_timeout_does_not_cache_an_incomplete_scan(self):
        # The matching record appears before a duplicate that invalidates it.
        record = f'.{EXE} type=file sha256digest={DIGEST}\n'
        padding = '#' * 65_535 + '\n'
        self.write_receipt(entry=record + padding + record)
        budget = Mock(return_value=.1)
        real_open = gzip.open
        reads = []

        @contextmanager
        def delayed_manifest(*args, **kwargs):
            with real_open(*args, **kwargs) as stream:
                def readline(size):
                    line = stream.readline(size)
                    reads.append(len(line))
                    if len(line) == 65_536:
                        budget.return_value = 0
                    return line

                yield Mock(readline=readline)

        with patch.object(arch_package.gzip, 'open', side_effect=delayed_manifest):
            self.assertIsNone(arch_package.package_digest('client', EXE, verification_budget=budget))
        self.assertEqual(reads, [len(record), len(padding)])
        budget.return_value = .1
        with patch.object(arch_package.gzip, 'open', wraps=real_open) as reopened:
            self.assertIsNone(arch_package.package_digest('client', EXE, verification_budget=budget))
            reopened.assert_called_once()

        self.write_receipt(entry=record)
        self.assertEqual(arch_package.package_digest('client', EXE, verification_budget=budget), DIGEST)
        budget.return_value = 0
        self.assertIsNone(arch_package.package_digest('client', EXE, verification_budget=budget))

    def test_package_identity_round_trips_and_cannot_use_flatpak_or_other_paths(self):
        rule = Rule('opensnitch', 'allow', 'always', executable=EXE, app_identity=APP, arch_package=True)
        self.assertEqual(Rule(**rule.to_record()), rule)
        self.assertTrue(rule.handled_locally)
        for changes in ({'executable': '/opt/client'}, {'flatpak_publisher': True}, {'app_identity': ''},
                        {'arch_helpers': 'yes'}, {'arch_helpers': True, 'arch_package': False}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                Rule(**(rule.to_record() | changes))

    def test_registered_helpers_require_one_systemd_unit_and_distinct_package_executable_paths(self):
        primary = {'package': 'client', 'executable': EXE}
        helpers = {'service': SERVICE, 'helpers': [HELPER]}
        with patch.object(arch_package, 'read_protected_json') as read:
            read.return_value = {'apps': {APP: primary | helpers}}
            self.assertEqual(arch_package.registered_helpers(APP, EXE), (HELPER,))
            self.assertEqual(arch_package.registered_helpers(APP, '/usr/bin/old-client'), ())
            for invalid in ({'service': ''}, {'service': '../client.service'}, {'helpers': [EXE]},
                            {'helpers': [HELPER, HELPER]}, {'helpers': ['/tmp/client']}, {'helpers': HELPER},
                            {'scope': SCOPE}):
                read.return_value = {'apps': {APP: primary | helpers | invalid}}
                self.assertEqual(arch_package.read_catalogue(), {})
            read.return_value = {'apps': {APP: primary | {'helpers': [HELPER]}}}
            self.assertEqual(arch_package.read_catalogue(), {})
            read.return_value = {'apps': {APP: primary | {'scope': SCOPE, 'helpers': [HELPER]}}}
            self.assertEqual(arch_package.registered_helpers(APP, EXE), (HELPER,))
            read.return_value = {'apps': {APP: primary | {'scope': 'init.scope', 'helpers': [HELPER]}}}
            self.assertEqual(arch_package.read_catalogue(), {})

    def test_service_instance_requires_active_manager_and_protected_kernel_cgroup(self):
        group_root = self.db.parent / 'cgroup'
        group_path = group_root / CGROUP[1:]
        group_path.mkdir(parents=True)
        (group_root / 'cgroup.controllers').touch()
        props = {'Id': SERVICE, 'ActiveState': 'active', 'SubState': 'running', 'Delegate': 'no',
                 'Type': 'exec', 'KillMode': 'control-group', 'ExecMainPID': '100',
                 'ControlGroup': CGROUP, 'ControlGroupId': str(group_path.stat().st_ino),
                 'MainPID': '100', 'InvocationID': 'a' * 32}
        with (patch.object(arch_package, 'CGROUP_ROOT', group_root),
              patch.object(arch_package.subprocess, 'run') as run):
            for changes, permitted in (({}, True), ({'Delegate': 'yes'}, False),
                                       ({'ActiveState': 'inactive'}, False), ({'ControlGroupId': '1'}, False),
                                       ({'ControlGroup': '/user.slice/client.service'}, False)):
                report = '\n'.join(f'{key}={value}' for key, value in (props | changes).items())
                run.return_value = CompletedProcess([], 0, stdout=report)
                with self.subTest(changes=changes):
                    self.assertEqual(bool(arch_package.active_service(SERVICE)), permitted)
            with patch.object(arch_package, 'trusted_path', return_value=False):
                run.return_value = CompletedProcess([], 0, stdout='\n'.join(f'{k}={v}' for k, v in props.items()))
                self.assertIsNone(arch_package.active_service(SERVICE))

    def test_helper_decision_checks_both_binaries_exact_membership_and_stable_activation(self):
        entry = {'package': 'client', 'executable': EXE, 'service': SERVICE, 'helpers': [HELPER]}
        uid = os.getuid()
        unit = arch_package.ServiceInstance(CGROUP, 123, 100, 'a' * 32)
        alive = Mock(return_value=True)
        with (patch.object(arch_package, 'read_catalogue', return_value={APP: entry}),
              patch.object(arch_package, 'active_service', return_value=unit) as active,
              patch.object(arch_package, 'process_cgroup', return_value=CGROUP) as cgroup,
              patch.object(arch_package, 'process_anchor', side_effect=lambda pid, *args, **kwargs:
                           f'{pid}:{pid}:2:3') as anchor,
              patch.object(arch_package, 'watch_process', return_value=nullcontext(alive)) as watch,
              patch.object(arch_package, 'verify_running_binary', return_value=True) as verify):
            def approve():
                return arch_package.approved_running_arch_helper(APP, EXE, HELPER, 101, uid)

            self.assertTrue(approve())
            self.assertEqual({entry.args[:4] for entry in verify.call_args_list},
                             {('client', EXE, 100, uid), ('client', HELPER, 101, uid)})
            alive.side_effect = (True, False)
            self.assertFalse(approve())
            alive.side_effect = None
            self.assertEqual([call.args for call in watch.call_args_list], [(100,), (100,)])
            cgroup.return_value = '/user.slice/example.scope'
            self.assertFalse(approve())
            cgroup.return_value = CGROUP
            verify.side_effect = (True, False)
            self.assertFalse(approve())
            verify.side_effect = None
            active.side_effect = (unit, arch_package.ServiceInstance(CGROUP, 123, 100, 'b' * 32))
            self.assertFalse(approve())
            active.side_effect = None
            anchor.side_effect = None
            anchor.return_value = ''
            self.assertFalse(approve())

    def test_scope_instance_requires_an_active_transient_nondelegated_system_scope(self):
        group_root = self.db.parent / 'cgroup'
        group_path = group_root / SCOPE_GROUP[1:]
        group_path.mkdir(parents=True)
        (group_root / 'cgroup.controllers').touch()
        properties = {'Id': SCOPE, 'ActiveState': 'active', 'SubState': 'running', 'Transient': 'yes',
                      'Delegate': 'no', 'ControlGroup': SCOPE_GROUP, 'ControlGroupId': str(group_path.stat().st_ino),
                      'InvocationID': 'a' * 32}
        with (patch.object(arch_package, 'CGROUP_ROOT', group_root),
              patch.object(arch_package.subprocess, 'run') as run):
            for changes, permitted in (({}, True), ({'Delegate': 'yes'}, False), ({'Transient': 'no'}, False),
                                       ({'ControlGroup': f'/user.slice/{SCOPE}'}, False),
                                       ({'SubState': 'abandoned'}, False), ({'ControlGroupId': '1'}, False),
                                       ({'InvocationID': '0' * 32}, False)):
                run.return_value = CompletedProcess([], 0, stdout='\n'.join(
                    f'{key}={value}' for key, value in (properties | changes).items()))
                with self.subTest(changes=changes):
                    self.assertEqual(bool(arch_package.active_scope(SCOPE)), permitted)

    def test_registered_arch_helper_systemd_checks_use_the_remaining_budget(self):
        root = self.db.parent / 'cgroup'
        root.mkdir()
        (root / 'cgroup.controllers').touch()
        for kind, name, cgroup in (('service', SERVICE, CGROUP), ('scope', SCOPE, SCOPE_GROUP)):
            group = root / cgroup[1:]
            group.mkdir(parents=True)
            entry = {'package': 'client', 'executable': EXE, kind: name, 'helpers': [HELPER]}
            properties = {'Id': name, 'ActiveState': 'active', 'SubState': 'running', 'Delegate': 'no',
                          'ControlGroup': cgroup, 'ControlGroupId': str(group.stat().st_ino),
                          'InvocationID': 'a' * 32, 'Transient': 'yes', 'Type': 'exec',
                          'KillMode': 'control-group', 'ExecMainPID': '100', 'MainPID': '100'}
            manager_output = '\n'.join(f'{key}={value}' for key, value in properties.items())
            for initial, hash_time, timeouts, hashes, expected in (
                (.4, .1, (.4, .2), 2, True),
                (.15, .2, (.15,), 1, False),
                (.3, .2, (.3,), 2, False),
                (0, .1, (), 0, False),
                (3, .1, (1, 1), 2, True),
                (None, 0, (1, 1), 2, True),
            ):
                with self.subTest(kind=kind, initial=initial, hash_time=hash_time):
                    remaining = initial

                    def verify_binary(*_args, **_kwargs):
                        nonlocal remaining
                        if remaining is not None:
                            remaining -= hash_time
                        return True

                    def budget():
                        return remaining

                    with (patch.object(arch_package, 'CGROUP_ROOT', root),
                          patch.object(arch_package, 'read_catalogue', return_value={APP: entry}),
                          patch.object(arch_package.subprocess, 'run',
                                       return_value=CompletedProcess([], 0, stdout=manager_output)) as query,
                          patch.object(arch_package, 'process_parent', return_value=100),
                          patch.object(arch_package, 'process_cgroup', return_value=cgroup),
                          patch.object(arch_package, 'process_anchor', side_effect=lambda pid, *_args, **_kwargs:
                                       f'{pid}:{pid}:2:3'),
                          patch.object(arch_package, 'watch_process', return_value=nullcontext(lambda: True)),
                          patch.object(arch_package, 'verify_running_binary', side_effect=verify_binary) as verify):
                        verdict = arch_package.approved_running_arch_helper(
                            APP, EXE, HELPER, 101, os.getuid(), verification_budget=budget)
                    self.assertEqual(verdict, expected)
                    self.assertEqual(verify.call_count, hashes)
                    for binary in verify.call_args_list:
                        self.assertIs(binary.kwargs['verification_budget'], budget)
                    self.assertEqual(query.call_count, len(timeouts))
                    for lookup, limit in zip(query.call_args_list, timeouts, strict=True):
                        self.assertAlmostEqual(lookup.kwargs['timeout'], limit)

    def test_scope_helpers_require_the_live_verified_parent_in_the_same_scope(self):
        entry = {'package': 'client', 'executable': EXE, 'scope': SCOPE, 'helpers': [HELPER]}
        uid = os.getuid()
        proc = self.db.parent / 'proc'
        for pid, parent, start in ((100, 1, 10), (101, 100, 20)):
            folder = proc / str(pid)
            folder.mkdir(parents=True)
            (folder / 'cgroup').write_text(f'0::{SCOPE_GROUP}\n')
            stat = f'{pid} (test) with parens) S {parent}' + ' 0' * 17 + f' {start}\n'
            (folder / 'stat').write_text(stat)
        helper = proc / '101'

        with (patch.object(arch_package, 'read_catalogue', return_value={APP: entry}),
              patch.object(arch_package, 'active_scope',
                           return_value=arch_package.UnitCgroup(SCOPE_GROUP, 123, 'a' * 32)) as active,
              patch.object(arch_package, 'process_anchor', side_effect=lambda pid, *args, **kwargs:
                           f'{pid}:{pid}:2:3'),
              patch.object(arch_package, 'watch_process', return_value=nullcontext(None)) as watch,
              patch.object(arch_package, 'verify_running_binary', return_value=True) as verify):
            instance = active.return_value

            def approve():
                return arch_package.approved_running_arch_helper(APP, EXE, HELPER, 101, uid, proc=proc)

            self.assertFalse(approve())
            watch.assert_called_once_with(100)
            verify.assert_not_called()
            watch.return_value = nullcontext(lambda: True)
            self.assertTrue(approve())
            self.assertEqual({call.args[:4] for call in verify.call_args_list},
                             {('client', EXE, 100, uid), ('client', HELPER, 101, uid)})
            verify.side_effect = (True, False)
            self.assertFalse(approve())
            verify.side_effect = None
            active.side_effect = (instance, arch_package.UnitCgroup(SCOPE_GROUP, 123, 'b' * 32))
            self.assertFalse(approve())
            active.side_effect = None
            (proc / '100' / 'cgroup').write_text('0::/system.slice/other.scope\n')
            self.assertFalse(approve())
            (proc / '100' / 'cgroup').write_text(f'0::{SCOPE_GROUP}\n')

            def reparent(*args, **kwargs):
                stat = (helper / 'stat').read_text().replace('S 100', 'S 1')
                (helper / 'stat').write_text(stat)
                return True

            verify.side_effect = reparent
            self.assertFalse(approve())

    def test_scope_helper_candidate_skips_the_same_executable_outside_the_registered_system_scope(self):
        entry = {'package': 'client', 'executable': EXE, 'scope': SCOPE, 'helpers': [HELPER]}
        with (patch.object(arch_package, 'read_catalogue', return_value={APP: entry}),
              patch.object(arch_package, 'process_cgroup') as group):
            group.return_value = SCOPE_GROUP
            self.assertTrue(arch_package.helper_candidate(APP, EXE, HELPER, 101, os.getuid()))
            for other in (f'/user.slice/user-1000.slice/{SCOPE}', '/system.slice/unrelated.scope'):
                group.return_value = other
                self.assertFalse(arch_package.helper_candidate(APP, EXE, HELPER, 101, os.getuid()))
