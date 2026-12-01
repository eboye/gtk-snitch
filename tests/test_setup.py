from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.preferences import WorkspacePreferences, load_workspace, save_workspace
from gtksnitch.setup import distribution_family, install_command, terminal_command


class SetupTests(TestCase):
    def test_setup_marker_survives_relaunch_and_preserves_existing_workspaces(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory) / 'workspace.json'
            with patch('gtksnitch.preferences.workspace_path', return_value=workspace):
                self.assertFalse(load_workspace().setup_completed)
                workspace.write_text('{"appearance":"dark"}', encoding='utf-8')
                existing = load_workspace()
                self.assertTrue(existing.setup_completed)
                self.assertEqual(existing.appearance, 'dark')
                save_workspace(WorkspacePreferences(appearance='light', setup_completed=False))
                self.assertFalse(load_workspace().setup_completed)
                save_workspace(WorkspacePreferences(appearance='dark', setup_completed=True))
                self.assertEqual(load_workspace().appearance, 'dark')
                self.assertTrue(load_workspace().setup_completed)

    def test_commands_use_distro_family_and_known_feature(self):
        family = distribution_family({'ID': 'cachyos', 'ID_LIKE': 'arch'})
        self.assertEqual(install_command(family, 'monitor'), 'sudo pacman -S --needed iproute2')
        self.assertEqual(install_command(family, 'dns'), 'sudo pacman -S --needed dnsproxy')
        self.assertEqual(install_command(distribution_family({'ID': 'ubuntu'}), 'capture'), 'sudo apt install tcpdump')
        self.assertIsNone(install_command('fedora', 'opensnitch'))
        self.assertIsNone(install_command('unknown', 'capture'))
        self.assertIsNone(install_command(family, 'anything; wrong'))

    def test_terminal_has_no_shell_or_command_arguments(self):
        for programs, expected in (
            ({'xdg-terminal-exec': '/bin/xdg-terminal-exec', 'gnome-terminal': '/bin/gnome-terminal'},
             ('/bin/xdg-terminal-exec',)),
            ({'gnome-terminal': '/bin/gnome-terminal'}, ('/bin/gnome-terminal',)),
            ({}, None),
        ):
            with patch('gtksnitch.setup.which', side_effect=programs.get):
                self.assertEqual(terminal_command(), expected)


class SetupInstallerTests(TestCase):
    def command(self, family, feature, *, pkexec='/usr/bin/pkexec'):
        from gtksnitch.setup import package_install_argv

        executables = {'pacman': '/usr/bin/pacman', 'apt-get': '/usr/bin/apt-get', 'dnf': '/usr/bin/dnf',
                       'pkexec': pkexec}
        with patch('gtksnitch.setup.distribution_family', return_value=family), \
                patch('gtksnitch.setup.binary', side_effect=executables.get), \
                patch('gtksnitch.setup.os.geteuid', return_value=1000):
            return package_install_argv(feature)

    def test_installs_only_known_packages_with_a_fixed_absolute_command(self):
        self.assertEqual(self.command('arch', 'dns'),
                         ('/usr/bin/pkexec', '--disable-internal-agent', '/usr/bin/pacman',
                          '-S', '--needed', '--noconfirm', '--', 'dnsproxy'))
        self.assertTrue(self.command('debian', 'capture')[-1] == 'tcpdump')
        self.assertTrue(self.command('fedora', 'trace')[-1] == 'traceroute')
        for family, feature in (('arch', '--config=/tmp/packages'), ('debian', '/tmp/package.deb'),
                                ('fedora', 'opensnitch'), ('unknown', 'capture')):
            with self.subTest(family=family, feature=feature), self.assertRaises(ValueError):
                self.command(family, feature)
        with self.assertRaisesRegex(OSError, 'Polkit'):
            self.command('arch', 'monitor', pkexec='')

    def test_install_handles_success_denial_and_cancel_without_running_a_shell(self):
        from subprocess import CompletedProcess

        from gtksnitch.setup import install_setup_tool

        argv = ('/usr/bin/pkexec', '--disable-internal-agent', '/usr/bin/pacman', '-S', 'traceroute')
        with patch('gtksnitch.setup.package_install_argv', return_value=argv), \
                patch('gtksnitch.setup.run') as execute:
            execute.return_value = CompletedProcess(argv, 0, '', '')
            self.assertTrue(install_setup_tool('trace'))
            self.assertEqual(execute.call_args.args, (argv,))
            self.assertEqual(execute.call_args.kwargs.get('cwd'), '/')
            self.assertFalse(execute.call_args.kwargs.get('shell', False))
            execute.return_value = CompletedProcess(argv, 126, '', 'cancelled')
            self.assertFalse(install_setup_tool('trace'))
            execute.return_value = CompletedProcess(argv, 1, '', 'package database is locked')
            with self.assertRaisesRegex(OSError, 'package database is locked'):
                install_setup_tool('trace')
