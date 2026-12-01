import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.uninstall import APP_ID, UninstallPaths, main, prepare_network, uninstall


class UninstallTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = UninstallPaths(self.root / 'config', self.root / 'data', self.root / 'state',
                                    self.root / 'cache', self.root / 'run', self.root / 'flatpak')
        for path in self.paths.app_data:
            path.mkdir(parents=True)
            (path / 'sample').write_text('retained data')
        self.paths.helper.mkdir()
        (self.paths.helper / 'run').touch()
        (self.paths.state / 'firewall-rules.json').write_text('{}')
        for path in (self.paths.unit, self.paths.activation):
            path.parent.mkdir(parents=True)
            path.touch()

    def apply(self, *, remove_data, fail=False):
        commands = []
        network = Mock(side_effect=OSError('DNS restoration failed') if fail else None)
        with (patch('gtksnitch.uninstall.stop_apps', side_effect=lambda: commands.append(('stop apps',))),
              patch('gtksnitch.uninstall.prepare_network', network),
              patch('gtksnitch.uninstall.command', side_effect=lambda *args: commands.append(args))):
            uninstall(self.paths, remove_data=remove_data, flatpak_installed=True, stop_relay=False)
        return network, commands

    def test_keep_removes_only_the_app_and_helper(self):
        network, commands = self.apply(remove_data=False)
        network.assert_called_once_with(self.paths, remove_data=False)
        self.assertIn(('flatpak', 'uninstall', '--user', '--app', '--assumeyes', APP_ID), commands)
        self.assertFalse(self.paths.helper.exists())
        self.assertFalse(self.paths.unit.exists())
        self.assertFalse(self.paths.activation.exists())
        self.assertTrue(all((path / 'sample').exists() for path in self.paths.app_data))

    def test_remove_targets_only_gtksnitch_data_and_keeps_adjacent_files(self):
        unrelated = self.paths.state.parent / 'another-app'
        unrelated.mkdir()
        network, commands = self.apply(remove_data=True)
        network.assert_called_once_with(self.paths, remove_data=True)
        self.assertIn(('flatpak', 'uninstall', '--user', '--app', '--assumeyes', '--delete-data', APP_ID), commands)
        self.assertFalse(any(path.exists() for path in self.paths.app_data))
        self.assertTrue(unrelated.exists())

    def test_keep_stops_installed_hash_watch_and_keeps_its_settings(self):
        self.paths.hash_watch_unit.touch()
        watches = self.paths.state / 'app-hash-watches.json'
        watches.touch()
        _, commands = self.apply(remove_data=False)
        self.assertIn(('systemctl', '--user', 'disable', '--now', self.paths.hash_watch_unit.name), commands)
        self.assertFalse(self.paths.hash_watch_unit.exists())
        self.assertTrue(watches.exists())

    def test_cleanup_failure_keeps_installed_components_and_data(self):
        with self.assertRaisesRegex(OSError, 'DNS restoration failed'):
            self.apply(remove_data=True, fail=True)
        self.assertTrue(self.paths.helper.exists())
        self.assertTrue(self.paths.unit.exists())
        self.assertTrue(all((path / 'sample').exists() for path in self.paths.app_data))

    def test_keep_archives_dns_and_disables_rules_after_restoring_dns(self):
        service = Mock()
        service.read_dns_settings.return_value = {'managed': True, 'settings': {'primary': 'quad9'}}
        service.configure_dns.return_value = {'managed': False}
        with patch('gtksnitch.uninstall.HostClient', return_value=service):
            prepare_network(self.paths, remove_data=False)
        self.assertEqual([call[0] for call in service.mock_calls], ['read_dns_settings', 'configure_dns', 'set_enabled'])
        self.assertEqual(service.set_enabled.call_args.args, (False,))
        snapshot = self.paths.state / 'encrypted-dns-before-uninstall.json'
        self.assertEqual(json.loads(snapshot.read_text()), {'primary': 'quad9'})
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)

    def test_pending_dns_cleanup_prevents_rule_removal(self):
        service = Mock()
        service.read_dns_settings.return_value = {'managed': True, 'settings': None}
        service.configure_dns.return_value = {'managed': True}
        with (patch('gtksnitch.uninstall.HostClient', return_value=service),
              self.assertRaisesRegex(RuntimeError, 'cleanup is incomplete')):
            prepare_network(self.paths, remove_data=True)
        service.reset.assert_not_called()

    def test_keep_with_no_rules_does_not_create_a_disabled_policy(self):
        (self.paths.state / 'firewall-rules.json').unlink()
        service = Mock()
        service.read_dns_settings.return_value = {'managed': False}
        with patch('gtksnitch.uninstall.HostClient', return_value=service):
            prepare_network(self.paths, remove_data=False)
        service.set_enabled.assert_not_called()

    def test_cancellation_and_preview_do_not_run_uninstall(self):
        with (patch('gtksnitch.uninstall.UninstallPaths.load', return_value=self.paths),
              patch('gtksnitch.uninstall.flatpak_installations', return_value=(True, False)),
              patch('gtksnitch.uninstall.relay_present', return_value=False),
              patch('gtksnitch.uninstall.uninstall') as execute, patch('builtins.print')):
            self.assertEqual(main(['--dry-run']), 0)
            with patch('builtins.input', side_effect=['2', '']):
                self.assertEqual(main([]), 0)
        execute.assert_not_called()
