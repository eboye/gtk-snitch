Name: gtksnitch
Version: %{gtk_snitch_version}
Release: 1%{?dist}
Summary: GTK 4 network monitor and firewall companion for Linux
License: LicenseRef-Unspecified
URL: https://github.com/eboye/gtk-snitch
BuildArch: noarch
Source0: payload.tar
# The Python modules and GI typelibs are private and loaded dynamically.
AutoReqProv: no
%if 0%{?gtk_snitch_suse}
Requires: python3
Requires: python3dist(pygobject), python3dist(pycairo), python3dist(numpy)
Requires: python3dist(cryptography), python3dist(maxminddb)
Requires: typelib-1_0-Gtk-4_0 >= 4.16, typelib-1_0-Adw-1 >= 1.7
Requires: typelib-1_0-Rsvg-2_0, typelib-1_0-Soup-3_0, typelib-1_0-Secret-1
Requires: iproute2, adwaita-icon-theme
%else
Requires: python3, python3-gobject, python3-cairo, python3-numpy
Requires: python3-cryptography, python3-maxminddb
Requires: gtk4 >= 4.16, libadwaita >= 1.7, librsvg2, libsoup3, libsecret
Requires: iproute, adwaita-icon-theme
%endif
Suggests: tcpdump, traceroute

%description
See live Linux connections on an offline map or 3D globe, inspect traffic,
and manage access with supported host firewall backends.

%install
mkdir -p %{buildroot}
tar -xf %{SOURCE0} -C %{buildroot}

%files
/usr/bin/gtksnitch
/usr/lib/gtksnitch
/usr/share/applications/io.github.gtksnitch.Monitor.desktop
/usr/share/dbus-1/services/io.github.gtksnitch.Monitor.service
/usr/share/icons/hicolor/scalable/apps/io.github.gtksnitch.Monitor.svg
/usr/share/metainfo/io.github.gtksnitch.Monitor.metainfo.xml
