from gi.repository import Adw, Gio, GLib, Gtk

from .connection_explanations import (
    connection_research,
    desktop_metadata_executable,
    explain_connection,
    local_desktop_metadata,
)
from .firewall_ui import run_job
from .ui import content_box, dialog_layout, set_feedback, wrap_label


def add_field(group, title, detail):
    value = wrap_label(detail)
    value.set_selectable(True)
    row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3, margin_bottom=8)
    row.append(wrap_label(title, 'dim-label'))
    row.append(value)
    group.add(row)


class ConnectionExplanationDialog(Adw.Dialog):
    def __init__(self, parent, connection):
        super().__init__(title='Connection explanation', content_width=470, content_height=480)
        self.parent_window = parent
        self.connection = connection
        content = content_box()
        self.summary = wrap_label('Connection purpose is unknown', 'title-3')
        content.append(self.summary)
        content.append(wrap_label(
            'Recorded details and installed declarations come from this device. Transfer contents are unknown.', 'dim-label',
        ))
        explanation = explain_connection(connection)
        for heading, fields in (('Recorded evidence', explanation.recorded), ('Attribution clues', explanation.clues)):
            if fields:
                group = Adw.PreferencesGroup(title=heading)
                for name, value in fields:
                    add_field(group, name, value)
                content.append(group)
        if desktop_metadata_executable(connection):
            self.metadata = Adw.PreferencesGroup(
                title='Installed app metadata',
                description='Read the locally installed desktop entry for the recorded executable.',
            )
            button = Gtk.Button(label='Read local app metadata', halign=Gtk.Align.START)
            button.connect('clicked', self.read_metadata)
            self.metadata.add(button)
            content.append(self.metadata)
        if queries := connection_research(connection):
            research = Adw.PreferencesGroup(title='Online research',
                                            description='Preview a search for a public peer before opening it in your browser.')
            self.research_feedback = wrap_label()
            self.research_feedback.set_visible(False)
            research.add(self.research_feedback)
            for query in queries:
                row = Adw.ActionRow(title=query.label, subtitle=query.identifier, use_markup=False)
                button = Gtk.Button(label='Preview…', valign=Gtk.Align.CENTER)
                button.update_property([Gtk.AccessibleProperty.LABEL], [f'Preview search for {query.identifier}'])
                button.connect('clicked', self.preview_research, query)
                row.add_suffix(button)
                row.set_activatable_widget(button)
                research.add(row)
            content.append(research)
        dialog_layout(self, content)

    def read_metadata(self, button):
        button.set_sensitive(False)
        self.metadata.set_description('Checking installed app metadata…')
        helper = getattr(self.parent_window.get_application(), 'host', None)

        def load():
            if helper is not None:
                return helper.read_connection_metadata(self.connection)
            return local_desktop_metadata(self.connection, Gio.AppInfo.get_all())

        def loaded(data, error):
            if error:
                self.metadata.set_description(error)
                button.set_sensitive(True)
                return
            self.metadata.remove(button)
            if data is None:
                self.metadata.set_description('No unique matching desktop entry provided relevant metadata.')
                return
            self.metadata.set_description('Declared by the installed desktop entry.')
            add_field(self.metadata, 'Desktop entry', data.source)
            if data.description:
                add_field(self.metadata, 'App description', data.description)
            if data.purpose:
                self.summary.set_label('App-declared connection purpose')
                add_field(self.metadata, 'Declared connection purpose', data.purpose)
            if data.block_consequences:
                add_field(self.metadata, 'Declared effect of blocking', data.block_consequences)

        run_job(self.parent_window, load, loaded)

    def preview_research(self, _button, query):
        preview = Adw.AlertDialog(
            heading='Review online search',
            body='Your browser will send the query below to DuckDuckGo. Results may offer clues about the connection.',
        )
        details = Adw.PreferencesGroup()
        add_field(details, query.source, query.identifier)
        add_field(details, 'Search query', query.query)
        add_field(details, 'Browser URL', query.url)
        preview.set_extra_child(details)
        preview.add_response('cancel', 'Cancel')
        preview.add_response('search', 'Search in browser')
        preview.set_close_response('cancel')
        preview.set_default_response('cancel')
        preview.connect('response::search', lambda *_: self.open_research(query))
        preview.present(self.parent_window)

    def open_research(self, query):
        set_feedback(self.research_feedback, '')
        launcher = Gtk.UriLauncher.new(query.url)

        def launched(source, result):
            try:
                source.launch_finish(result)
            except GLib.Error:
                set_feedback(self.research_feedback, 'Could not open the search in your browser.', error=True)

        launcher.launch(self.parent_window, None, launched)


def show_connection_explanation(parent, connection):
    ConnectionExplanationDialog(parent, connection).present(parent)


def connection_explanation_button(parent, connection):
    button = Gtk.Button(label='Explain connection…', halign=Gtk.Align.START)
    button.connect('clicked', lambda _button: show_connection_explanation(parent, connection))
    return button
