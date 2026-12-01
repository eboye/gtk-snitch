import cairo
from gi.repository import Adw, GObject, Gtk

from .firewall_ui import enum_row, options, run_job
from .preferences import TRAFFIC_HISTORY_RETENTION
from .setup import install_command
from .ui import content_box, symbolic_icon, vertical_scroll, wrap_label

SETUP_STEPS = ('Welcome', 'Preferences', 'Linux setup')
APPEARANCES = {'system': 'Follow system', 'light': 'Light', 'dark': 'Dark'}
OPENSNITCH_GUIDE = 'https://github.com/evilsocket/opensnitch/wiki/Configurations'
DNS_PROXY_GUIDE = 'https://github.com/AdguardTeam/dnsproxy'


def draw_ready_checkmark(widget, cr, width, height):
    color = widget.get_color()
    cr.set_source_rgba(color.red, color.green, color.blue, color.alpha)
    cr.scale(width / 16, height / 16)
    cr.set_line_width(2)
    cr.set_line_cap(cairo.LineCap.ROUND)
    cr.set_line_join(cairo.LineJoin.ROUND)
    cr.move_to(3.5, 8)
    cr.line_to(6.5, 11)
    cr.line_to(12.5, 5)
    cr.stroke()


def ready_checkmark():
    mark = Gtk.DrawingArea(content_width=16, content_height=16, valign=Gtk.Align.CENTER, css_classes=['success'])
    mark.set_draw_func(draw_ready_checkmark)
    return mark


def wizard_button(label, icon, **properties):
    content = Gtk.Box(spacing=6, halign=Gtk.Align.CENTER)
    content.append(symbolic_icon(icon))
    content.append(Gtk.Label(label=label))
    button = Gtk.Button(child=content, **properties)
    button.update_property([Gtk.AccessibleProperty.LABEL], [label])
    return button


def detail_row(group, title, subtitle, *icons):
    row = Adw.ActionRow(title=title, subtitle=subtitle, use_markup=False)
    if icons:
        row.add_prefix(symbolic_icon(*icons))
    group.add(row)
    return row


def setup_page(title, introduction):
    page = content_box(spacing=16)
    page.append(wrap_label(title, 'title-1'))
    page.append(wrap_label(introduction, 'dim-label'))
    return page


def instruction_row(child):
    row = Gtk.Box(margin_start=16, margin_end=16, margin_top=8, margin_bottom=8)
    child.set_hexpand(True)
    row.append(child)
    return row


def instruction_text(text):
    return instruction_row(wrap_label(text, 'dim-label'))


def command_row(title, command):
    content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
    content.append(wrap_label(title, 'heading'))
    command_box = Gtk.Box(spacing=6, css_classes=['setup-command'])
    value = wrap_label(command, 'mono')
    value.set_hexpand(True)
    value.set_selectable(True)
    value.set_valign(Gtk.Align.CENTER)
    command_box.append(value)
    copy = Gtk.Button(child=symbolic_icon('edit-copy-symbolic'), valign=Gtk.Align.CENTER, tooltip_text='Copy command')
    copy.add_css_class('flat')
    copy.update_property([Gtk.AccessibleProperty.LABEL], [f'Copy {title.lower()}'])

    def copy_command(button):
        button.get_clipboard().set(GObject.Value(str, command))
        button.set_child(ready_checkmark())
        button.set_tooltip_text('Copied')

    copy.connect('clicked', copy_command)
    command_box.append(copy)
    content.append(command_box)
    return instruction_row(content)


def documentation(label, uri):
    button = Gtk.LinkButton(label=label, uri=uri, halign=Gtk.Align.START, css_classes=['flat', 'setup-guide-link'])
    return instruction_row(button)


class SetupWizard(Adw.Dialog):
    def __init__(self, window, *, read_status, open_terminal, install_tool, complete):
        super().__init__(title='GTKSnitch Setup', content_width=590, content_height=585)
        self.window = window
        self.read_status = read_status
        self.open_terminal = open_terminal
        self.install_tool = install_tool
        self.installing = False
        self.complete = complete
        self.step = 0
        self.checked = False
        self.closed = False
        self.connect('closed', self.on_closed)

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.SLIDE_LEFT_RIGHT,
                               transition_duration=220, hhomogeneous=True, vhomogeneous=True)
        for name, page in zip(SETUP_STEPS, (self.welcome_page(), self.preferences_page(), self.tools_page())):
            self.stack.add_named(
                vertical_scroll(page), name,
            )

        self.progress = Gtk.Label(css_classes=['caption', 'dim-label'])
        header = Adw.HeaderBar(title_widget=Adw.WindowTitle(title='GTKSnitch Setup'))
        skip = Gtk.Button(label='Skip Setup')
        skip.add_css_class('flat')
        skip.connect('clicked', lambda _button: self.finish(skip=True))
        header.pack_start(skip)

        footer = Gtk.Box(spacing=8, margin_bottom=12, margin_top=9, margin_start=12, margin_end=12)
        self.back = Gtk.Button(label='Back')
        self.back.connect('clicked', lambda _button: self.goto(self.step - 1))
        footer.append(self.back)
        self.progress.set_hexpand(True)
        footer.append(self.progress)
        self.next = Gtk.Button(label='Continue')
        self.next.add_css_class('suggested-action')
        self.next.connect('clicked', self.advance)
        footer.append(self.next)
        self.save_error = wrap_label('', 'error')
        self.save_error.set_margin_start(16)
        self.save_error.set_margin_end(16)
        self.save_error.set_visible(False)
        bottom = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        bottom.append(self.save_error)
        bottom.append(footer)
        view = Adw.ToolbarView(content=self.stack)
        view.add_top_bar(header)
        view.add_bottom_bar(bottom)
        self.set_child(view)
        self.set_default_widget(self.next)
        self.goto(0)

    def welcome_page(self):
        page = setup_page(
            'See where your apps connect',
            'GTKSnitch maps live Linux connections and shows the apps, destinations, and traffic it can identify.',
        )
        icon = symbolic_icon('network-workgroup-symbolic', 'network-wired-symbolic', pixel_size=70)
        icon.set_halign(Gtk.Align.START)
        icon.add_css_class('accent')
        page.prepend(icon)
        group = Adw.PreferencesGroup()
        detail_row(group, 'Follow connections on the map',
                   'Select a route or a connection to see its endpoint, process, and transfer details.',
                   'mark-location-symbolic', 'find-location-symbolic')
        detail_row(group, 'Look back through activity',
                   'Filter by app or destination. Select a time range on the chart or open the connection log.',
                   'document-open-recent-symbolic', 'view-history-symbolic')
        detail_row(group, 'Control traffic when you choose',
                   'Use Linux firewall tools for IP rules and OpenSnitch for rules and prompts by app.',
                   'security-high-symbolic', 'security-medium-symbolic')
        page.append(group)
        return page

    def preferences_page(self):
        page = setup_page(
            'Make it yours',
            'You can change these choices from Settings at any time.',
        )
        group = Adw.PreferencesGroup()
        workspace = self.window.workspace
        self.appearance = enum_row(group, 'Appearance')
        self.appearance.add_prefix(symbolic_icon('preferences-desktop-theme-symbolic', 'applications-graphics-symbolic'))
        options(self.appearance, list(APPEARANCES.values()))
        self.appearance.set_selected(tuple(APPEARANCES).index(workspace.appearance))
        self.history = enum_row(group, 'Keep traffic history for')
        self.history.add_prefix(symbolic_icon('document-open-recent-symbolic'))
        self.history.set_subtitle('Connection history is stored on this device. Shortening retention removes older history.')
        retention = dict(TRAFFIC_HISTORY_RETENTION)
        if workspace.traffic_history_seconds not in retention:
            retention[workspace.traffic_history_seconds] = 'Current custom duration'
        self.history_choices = tuple(sorted(retention))
        options(self.history, [retention[seconds] for seconds in self.history_choices])
        self.history.set_selected(self.history_choices.index(workspace.traffic_history_seconds))
        self.favicons = Adw.SwitchRow(
            title='Fetch website favicons',
            subtitle='Get missing site icons from their websites. This makes extra connections.',
            active=workspace.fetch_favicons,
        )
        self.favicons.add_prefix(symbolic_icon('web-browser-symbolic', 'network-server-symbolic'))
        group.add(self.favicons)
        page.append(group)
        location = Adw.PreferencesGroup(title='Map location')
        detail_row(location, 'Automatic map origin',
                   'GTKSnitch asks your desktop for your approximate location. If unavailable, it looks up your public IP. '
                   'You can set the origin manually from the map.', 'mark-location-symbolic', 'find-location-symbolic')
        page.append(location)
        return page

    def tools_page(self):
        page = setup_page(
            'Check your Linux setup',
            'Live monitoring needs Linux socket access. Firewall rules, captures, and encrypted DNS use optional host tools.',
        )
        actions = Adw.WrapBox(child_spacing=8, line_spacing=8)
        self.recheck = wizard_button('Check Again', 'view-refresh-symbolic')
        self.recheck.connect('clicked', self.check)
        self.terminal = wizard_button('Open Terminal', 'utilities-terminal-symbolic', sensitive=False)
        self.terminal.connect('clicked', self.launch_terminal)
        for button in (self.recheck, self.terminal):
            actions.append(button)
        self.install_spinner = Gtk.Spinner(visible=False, valign=Gtk.Align.CENTER)
        actions.append(self.install_spinner)
        page.append(actions)
        self.feedback = wrap_label('', 'dim-label')
        page.append(self.feedback)
        self.checks = Adw.PreferencesGroup()
        page.append(self.checks)
        return page

    def advance(self, _button):
        if self.step == len(SETUP_STEPS) - 1:
            self.finish()
        else:
            self.goto(self.step + 1)

    def goto(self, step):
        self.step = step
        name = SETUP_STEPS[step]
        self.stack.set_visible_child_name(name)
        self.progress.set_label(f'{step + 1} of {len(SETUP_STEPS)} · {name}')
        self.back.set_sensitive(step > 0)
        self.next.set_label('Finish Setup' if step == len(SETUP_STEPS) - 1 else 'Continue')
        self.save_error.set_visible(False)
        if step == len(SETUP_STEPS) - 1 and not self.checked:
            self.check()

    def on_closed(self, _dialog):
        self.closed = True

    def finish(self, *, skip=False):
        preferences = {} if skip else {
            'appearance': tuple(APPEARANCES)[self.appearance.get_selected()],
            'traffic_history_seconds': self.history_choices[self.history.get_selected()],
            'fetch_favicons': self.favicons.get_active(),
        }
        try:
            self.complete(preferences)
        except OSError:
            self.save_error.set_label('Could not save setup preferences. Check your configuration folder permissions and try again.')
            self.save_error.set_visible(True)
        else:
            self.close()

    def check(self, *_args, message=''):
        if self.installing:
            return
        self.recheck.set_sensitive(False)
        self.terminal.set_sensitive(False)
        self.checks.set_sensitive(False)
        self.feedback.set_label('Checking installed tools…')
        run_job(self.window, self.read_status, lambda status, error: self.show_status(status, error, message))

    def launch_terminal(self, _button):
        self.terminal.set_sensitive(False)

        def opened(_value, error):
            if not self.closed:
                self.terminal.set_sensitive(True)
                self.feedback.set_label(error or 'Terminal opened. Paste the command you want to run there.')

        run_job(self.window, self.open_terminal, opened)

    def capability(self, title, subtitle, ready, *, optional=True):
        row = Adw.ExpanderRow(title=title, subtitle=subtitle, use_markup=False)
        icon = (ready_checkmark() if ready else
                symbolic_icon('dialog-information-symbolic' if optional else 'dialog-warning-symbolic',
                            'dialog-question-symbolic'))
        row.add_prefix(icon)
        self.checks.add(row)
        self.check_rows.append(row)
        return row

    def add_package(self, row, status, feature, label, fallback, *, in_header=True):
        if packages := status.get('installable', {}).get(feature):
            install = wizard_button('Install…', 'system-software-install-symbolic', valign=Gtk.Align.CENTER)
            install.update_property([Gtk.AccessibleProperty.LABEL], [label])
            install.connect('clicked', self.confirm_install, feature, label, packages)
            if in_header:
                row.add_suffix(install)
            else:
                detail = Gtk.Box(spacing=8)
                title = wrap_label(label, 'heading')
                title.set_hexpand(True)
                detail.append(title)
                detail.append(install)
                row.add_row(instruction_row(detail))
        if command := install_command(status.get('distribution'), feature):
            row.add_row(command_row(label, command))
        else:
            row.add_row(instruction_text(fallback))

    def confirm_install(self, _button, feature, label, packages):
        names = ', '.join(packages)
        body = (f'GTKSnitch will request {names} from your system’s configured repositories. '
                'Your desktop may ask for administrator authorization.')
        if feature == 'opensnitch':
            body += ' Your distribution’s package may start the OpenSnitch service.'
        dialog = Adw.AlertDialog(heading=f'{label}?', body=body)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('install', 'Install')
        dialog.set_response_appearance('install', Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.connect('response::install', lambda *_: self.start_install(feature, names))
        dialog.present(self)

    def start_install(self, feature, names):
        if self.installing:
            return
        self.installing = True
        self.checks.set_sensitive(False)
        self.recheck.set_sensitive(False)
        self.terminal.set_sensitive(False)
        self.install_spinner.set_visible(True)
        self.install_spinner.start()
        self.feedback.set_label(f'Installing {names}… Check for an administrator prompt.')

        def finished(installed, error):
            self.installing = False
            if self.closed:
                return
            self.install_spinner.stop()
            self.install_spinner.set_visible(False)
            message = error or ('Packages installed.' if installed else 'Installation canceled.')
            self.check(message=message)

        run_job(self.window, lambda: self.install_tool(feature), finished)

    def show_status(self, status, error, message=''):
        if self.closed:
            return
        self.checked = True
        self.recheck.set_sensitive(True)
        self.checks.set_sensitive(True)
        for row in getattr(self, 'check_rows', ()):
            self.checks.remove(row)
        self.check_rows = []

        if status is None:
            problem = error or 'Could not check the Linux host.'
            self.feedback.set_label(f'{message}\n{problem}' if message else problem)
            row = self.capability('Flatpak host helper', 'Needed to access the host’s live network data', False,
                                  optional=False)
            row.add_row(command_row('Install from the GTKSnitch source checkout', './packaging/install-host-helper'))
            row.add_row(instruction_text('Open a terminal from your app launcher. Run the command from the GTKSnitch source '
                                   'checkout and then choose Check Again.'))
            row.set_expanded(True)
            return

        self.terminal.set_sensitive(bool(status.get('terminal')))
        if status.get('installable'):
            help_text = 'Choose Install for a missing package or expand an item for terminal instructions.'
        else:
            help_text = 'Expand an item for terminal instructions. Commands starting with sudo may ask for your password.'
        self.feedback.set_label(message or help_text)
        self.add_monitor(status)
        self.add_opensnitch(status)
        self.add_ip_rules(status)
        self.add_connection_tools(status)
        self.add_dns(status)
        self.add_udp(status)

    def add_monitor(self, status):
        ready = status['monitor']
        row = self.capability('Live connection monitor', 'Ready · Linux socket inspection' if ready else
                              'Required · Install iproute to get the ss command', ready, optional=False)
        if ready:
            row.add_row(instruction_text('GTKSnitch reads TCP and UDP socket information from the host.'))
        else:
            self.add_package(row, status, 'monitor', 'Install socket tools', 'Install iproute2 for your distribution.')
            row.set_expanded(True)

    def add_opensnitch(self, status):
        connected = status['opensnitch_connected']
        row = self.capability('App firewall and prompts', 'Ready · OpenSnitch connected' if connected else
                              'Optional · Connect the OpenSnitch daemon', connected)
        if connected:
            row.add_row(instruction_text('Use the Firewall panel to create app rules. Choose a mode in Settings to handle '
                                   'unmatched outgoing connections.'))
            return
        if not status['opensnitch']:
            self.add_package(row, status, 'opensnitch', 'Install OpenSnitch',
                             'Install the OpenSnitch daemon for your distribution.')
        if not status['opensnitch_python']:
            self.add_package(row, status, 'python', 'Install bridge Python dependencies',
                             'Install grpcio and protobuf in the Python environment used by GTKSnitch.',
                             in_header=status['opensnitch'])
        if not status['opensnitch_bridge']:
            if self.window.get_application().host is None:
                row.add_row(command_row('Quit GTKSnitch, then relaunch from the source checkout',
                                        'GTK_SNITCH_OPENSNITCH=1 ./run'))
            else:
                row.add_row(command_row('Open the host helper override', 'systemctl --user edit gtksnitch-host.service'))
                row.add_row(command_row('Add this to the override', '[Service]\nEnvironment=GTK_SNITCH_OPENSNITCH=1'))
                row.add_row(command_row('Restart the host helper', 'systemctl --user restart gtksnitch-host.service'))
        row.add_row(command_row('Inspect the existing daemon service', 'systemctl cat opensnitchd.service'))
        row.add_row(command_row('Edit the daemon service override', 'sudo systemctl edit opensnitchd.service'))
        row.add_row(command_row('Add to the existing daemon start command', f'-ui-socket "{status["opensnitch_socket"]}"'))
        row.add_row(instruction_text('In the override, add [Service], an empty ExecStart= line, then the original ExecStart= '
                               'line with its flags preserved and the socket argument added. Close the stock OpenSnitch '
                               'UI before starting the daemon.'))
        row.add_row(command_row('Enable and start the daemon', 'sudo systemctl enable --now opensnitchd.service'))
        row.add_row(command_row('Restart the daemon after changing its configuration', 'sudo systemctl restart opensnitchd.service'))
        row.add_row(documentation('OpenSnitch configuration guide', OPENSNITCH_GUIDE))

    def add_ip_rules(self, status):
        ready = status['ip_rules']
        info = 'Ready · nftables and administrator authorization' if ready else 'Optional · Install nftables and Polkit'
        row = self.capability('IP and port rules', info, ready)
        if not ready:
            self.add_package(row, status, 'ip_rules', 'Install nftables and Polkit',
                             'Install nftables and your distribution’s Polkit tools.')
        explanation = 'Your desktop may ask for administrator authorization when you apply a rule.'
        if status['firewalld']:
            explanation += ' GTKSnitch can also use eligible outgoing firewalld policies.'
        row.add_row(instruction_text(explanation))

    def add_connection_tools(self, status):
        capture = self.capability('Packet capture', 'Ready · tcpdump installed' if status['capture'] else
                                  'Optional · Install tcpdump to save packet captures', status['capture'])
        if status['capture']:
            capture.add_row(instruction_text('Start a capture from a live connection. Administrator authorization may be required.'))
        else:
            self.add_package(capture, status, 'capture', 'Install tcpdump', 'Install tcpdump for your distribution.')
        trace = self.capability('Route tracing', 'Ready · traceroute installed' if status['trace'] else
                                'Optional · Install traceroute to show route hops', status['trace'])
        if status['trace']:
            trace.add_row(instruction_text('Trace a route from the connection’s details or context menu.'))
        else:
            self.add_package(trace, status, 'trace', 'Install traceroute', 'Install traceroute for your distribution.')

    def add_dns(self, status):
        resolved, proxy = status['resolved'], status['dnsproxy']
        subtitle = ('Tools detected · Configure in Settings' if resolved and proxy else
                    'Optional · TLS available with systemd-resolved' if resolved else
                    'Optional · Requires the systemd-resolved stub')
        row = self.capability('Encrypted DNS', subtitle, resolved and proxy)
        row.add_row(instruction_text('DNS over HTTPS and QUIC need dnsproxy. Settings → Encrypted DNS checks your network '
                               'and lets you choose a transport and provider.'))
        if not proxy:
            self.add_package(row, status, 'dns', 'Install dnsproxy', 'Install dnsproxy for your distribution.')
            row.add_row(documentation('dnsproxy installation guide', DNS_PROXY_GUIDE))

    def add_udp(self, status):
        ready = status['udp']
        row = self.capability('Detailed UDP statistics', 'Relay detected · UDP byte counts' if ready else
                              'Optional · Install the UDP accounting relay', ready)
        if ready:
            row.add_row(instruction_text('The relay can report byte counts for connected and short-lived UDP sockets when '
                                   'supported by your kernel.'))
        else:
            row.add_row(instruction_text('On a compatible systemd host, install Clang with BPF support, Linux headers, and '
                                   'libbpf development headers. Run the installer from the GTKSnitch source checkout.'))
            row.add_row(command_row('Install the UDP relay', 'sudo ./packaging/install-udp-accounting'))
