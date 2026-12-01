# GTKSnitch

GTKSnitch is a network monitor and firewall companion for Linux, built with GTK 4 and libadwaita. See where your applications connect, inspect the processes behind those connections, and manage access through supported firewall backends.

[Project website](https://eboye.github.io/gtk-snitch/) · [Download](https://github.com/eboye/gtk-snitch/releases/latest) · [Installation](#installation) · [User guide](docs/user-guide.md) · [Report an issue](https://github.com/eboye/gtk-snitch/issues)

## Trailer

https://github.com/user-attachments/assets/d7f5c0b7-c2b5-4bfd-8f2d-47bfe6cb4e92

[Watch the full 4K showcase](https://eboye.github.io/gtk-snitch/media/gtksnitch-showcase-4k.mp4)

## Features

- **Live map and 3D globe.** Follow connections on an offline atlas, inspect traceroute hops, and see which routes use a VPN tunnel.
- **Traffic inspection.** Filter activity by application, destination, or socket state. Inspect process ancestry, look up traffic spikes, and export a selected range as CSV.
- **Firewall controls.** Review connection requests, manage rules and profiles, and block known tracking domains. Available actions depend on your [firewall backend](docs/user-guide.md#firewall-rules).
- **Desktop integration.** Use the compact Control Center, view the map in fullscreen, or inspect encrypted DNS activity.

## Installation

Download a Debian/Ubuntu package, Fedora or openSUSE RPM, Arch package, Flatpak, or AppImage from the [latest release](https://github.com/eboye/gtk-snitch/releases/latest). See the [Linux packages guide](docs/packaging.md) for distro requirements, installation, and build commands.

Clone the repository and run the demo with sample connections.

```sh
git clone https://github.com/eboye/gtk-snitch.git
cd gtk-snitch
./run --demo
```

The native launcher needs Python 3, PyGObject, Pycairo, NumPy, GTK 4.16 or later, libadwaita 1.7 or later, and librsvg with its introspection bindings. Live socket monitoring also uses the `ss` command from iproute2. See the [native setup guide](docs/user-guide.md#run) for package names and optional dependencies.

### Build and install the Flatpak

Run these commands from the checkout.

```sh
./packaging/install-flatpak
flatpak run io.github.gtksnitch.Monitor
```

The installer builds the app for your account and installs the native host helper. It needs Flatpak Builder, the Flathub remote, and a systemd user session. The [Flatpak guide](docs/user-guide.md#flatpak) covers bundle installation and host requirements.

## Documentation

- [First-time setup](docs/user-guide.md#first-time-setup)
- [Connection filters and traffic history](docs/user-guide.md#filter-connections)
- [Terminal commands](docs/user-guide.md#terminal-commands)
- [Live routes, traceroute, and packet capture](docs/user-guide.md#live-routes-and-capture)
- [Firewall rules and managed accounts](docs/user-guide.md#firewall-rules)
- [Control Center and encrypted DNS](docs/user-guide.md#control-center-and-encrypted-dns)
- [Map sources and geolocation](docs/user-guide.md#offline-ip-geolocation)
