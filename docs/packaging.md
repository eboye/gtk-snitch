# Linux packages

Builds use the same GTKSnitch source, application ID, and desktop metadata across formats. Download installers from the [latest GTKSnitch release](https://github.com/eboye/gtk-snitch/releases/latest), or build from a checkout. Development builds are also available through the [Linux packages workflow](https://github.com/eboye/gtk-snitch/actions/workflows/packages.yml).

| Format | Distribution or runtime | Artifact |
| --- | --- | --- |
| Debian package | Debian 13, Ubuntu 26.04, and distributions with the same dependencies | `gtksnitch_0.1.0-1_all.deb` |
| Fedora RPM | Fedora 44 | `gtksnitch-0.1.0-1.fedora.noarch.rpm` |
| openSUSE RPM | openSUSE Tumbleweed | `gtksnitch-0.1.0-1.suse.noarch.rpm` |
| Pacman package | Arch Linux and compatible Arch-based systems | `gtksnitch-0.1.0-1-any.pkg.tar.zst` |
| Flatpak | GNOME Platform 51 on x86-64 or ARM64 | `GTKSnitch-0.1.0-x86_64.flatpak` or `GTKSnitch-0.1.0-aarch64.flatpak` |
| AppImage | x86-64 or ARM64 desktop Linux with glibc 2.41 or later | `GTKSnitch-0.1.0-x86_64.AppImage` or `GTKSnitch-0.1.0-aarch64.AppImage` |

The native packages require distro-provided GTK 4.16 or newer and libadwaita 1.7 or newer. Older distributions, including Ubuntu 24.04, can use the Flatpak if they can install the GNOME 51 runtime.

## Install

Use the command for your distribution. The examples use release 0.1.0. Run them from the directory containing the downloaded package.

| Package | Command |
| --- | --- |
| Debian or Ubuntu | `sudo apt install ./gtksnitch_0.1.0-1_all.deb` |
| Fedora | `sudo dnf install ./gtksnitch-0.1.0-1.fedora.noarch.rpm` |
| openSUSE | `sudo zypper install --allow-unsigned-rpm ./gtksnitch-0.1.0-1.suse.noarch.rpm` |
| Arch | `sudo pacman -U ./gtksnitch-0.1.0-1-any.pkg.tar.zst` |
| Flatpak (x86-64 example) | `flatpak install --user ./GTKSnitch-0.1.0-x86_64.flatpak` |

Start a native installation from the desktop app menu or with `gtksnitch`. Start the Flatpak with `flatpak run io.github.gtksnitch.Monitor`. Add `--demo` to try the map with sample traffic.

The AppImage bundles Python and GTK. It uses the host's kernel, graphics drivers, fonts, and command-line tools. Install iproute2 for live socket monitoring. If you use encrypted DNS over HTTPS or QUIC and are upgrading from 0.1.3 or earlier, apply the DNS settings again so the proxy can restart while the app is closed. Run the file from a directory you keep for applications so desktop shortcuts can find it later.

```sh
chmod +x GTKSnitch-0.1.0-x86_64.AppImage
./GTKSnitch-0.1.0-x86_64.AppImage
```

If FUSE is unavailable, run `APPIMAGE_EXTRACT_AND_RUN=1 ./GTKSnitch-0.1.0-x86_64.AppImage`.

After installing the Flatpak, run `./packaging/install-host-helper` from a matching source checkout to enable live monitoring and firewall controls. The [Flatpak setup guide](user-guide.md#flatpak) lists the host requirements. Use the [setup wizard](user-guide.md#first-time-setup) to check for optional OpenSnitch, nftables, traceroute, or packet capture support. The optional privileged UDP and firewall integrations have their own setup steps.

## Build

From the repository root, specify a version as `X.Y.Z`. Builds write to `dist/` by default. Use `--output DIRECTORY` to select another directory.

```sh
./packaging/build-packages deb --version 1.2.3
./packaging/build-packages rpm --version 1.2.3
./packaging/build-packages opensuse --version 1.2.3
./packaging/build-packages arch --version 1.2.3
./packaging/build-packages flatpak --version 1.2.3
```

- The Debian build uses `dpkg-deb`. The RPM builds use `rpmbuild` on their target distribution. Both stage the architecture-independent application files and declare distro-specific runtime dependencies.
- The Arch build uses `makepkg` from `base-devel`. Run it as a regular user.
- The Flatpak build uses `flatpak-builder` and the existing GNOME 51 manifest. Install `org.gnome.Platform//51` and `org.gnome.Sdk//51` from Flathub first. The builder exports a bundle and leaves the installed app alone. Use `--state-dir DIRECTORY` to set the build cache location.
- Build AppImage on a clean Debian 13 system of the target architecture. The container command below installs dependencies in the build container, verifies the AppImage tools, and bundles the runtime.

```sh
mkdir -p dist
docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/out" debian:trixie-slim \
  /src/packaging/ci/native-build appimage 1.2.3 /out
```

The [Linux packages workflow](../.github/workflows/packages.yml) builds and smoke-tests the packages and uploads them as Actions artifacts. Development builds default to `0.0.0`. You can also run the workflow manually with a package version.

## Publish a release

Push a new tag in `vX.Y.Z` format from a commit that includes the release workflow.

```sh
git tag -a v1.2.3 -m 'GTKSnitch 1.2.3'
git push origin refs/tags/v1.2.3
```

Once all eight package builds and smoke tests pass, GitHub Actions publishes a release with generated notes, the packages, and `SHA256SUMS`. If an upload fails, rerun the failed job to finish the draft. The landing page’s **Latest release** button opens the latest published release.
