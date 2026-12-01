"""Bundle the portable GTKSnitch runtime on a minimal Debian 13 build system."""

import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import sysconfig


PACKAGING = Path(__file__).resolve().parent
APP_ID = 'io.github.gtksnitch.Monitor'
PYTHON_MODULES = {'gi', 'cairo', 'numpy', 'cryptography', 'maxminddb', 'cffi', 'pycparser', '_cffi_backend',
                  'grpc', 'google'}
HOST_LIBRARIES = re.compile(r'^(?:ld-linux-|lib(?:c|m|mvec|dl|pthread|rt|resolv|nss_[^.]+)\.so|'
                            r'lib(?:GL|EGL|GLES|gbm|drm|vulkan|fontconfig|freetype)[^.]*\.so)')
GI_LIBRARIES = ('libgtk-4.so.1', 'libadwaita-1.so.0', 'librsvg-2.so.2', 'libsoup-3.0.so.0', 'libsecret-1.so.0',
                'libportal.so.1', 'libportal-gtk4.so.1', 'libostree-1.so.1')
IGNORE_PYTHON = shutil.ignore_patterns('__pycache__', '*.py[co]', 'tests')


def copy_tree(source, destination, ignore=None):
    shutil.copytree(source, destination, dirs_exist_ok=True, ignore=ignore)


def is_elf(file):
    if not file.is_file():
        return False
    with file.open('rb') as stream:
        return stream.read(4) == b'\x7fELF'


def library_dependencies(binaries):
    libraries = {}
    for binary in binaries:
        report = subprocess.check_output(['ldd', binary], text=True)
        for line in report.splitlines():
            name, separator, location = line.strip().partition(' => ')
            if not separator or HOST_LIBRARIES.match(name):
                continue
            if location == 'not found':
                raise ValueError(f'{binary} requires missing runtime library {name}.')
            libraries[name] = Path(location.rsplit(' (', 1)[0])
    return libraries


def relocate_elf(binary, library_dir):
    relative = os.path.relpath(library_dir, binary.parent)
    search_path = f'$ORIGIN/{relative}' if relative != '.' else '$ORIGIN'
    # Use DT_RPATH so GI and GTK can also dlopen indirect dependencies by name.
    subprocess.run(['patchelf', '--force-rpath', '--set-rpath', search_path, binary], check=True)


def stage_runtime(root):
    usr = root / 'usr'
    triplet = sysconfig.get_config_var('MULTIARCH')
    host_lib = Path('/usr/lib') / triplet
    lib = usr / 'lib' / triplet
    lib.mkdir(parents=True)
    python = usr / 'bin/python3'
    shutil.copy2(Path('/usr/bin/python3').resolve(), python)
    standard = Path(sysconfig.get_path('stdlib'))
    copy_tree(standard, usr / 'lib' / standard.name, IGNORE_PYTHON)
    modules = Path('/usr/lib/python3/dist-packages')
    bundled_modules = usr / 'lib/python3/dist-packages'
    bundled_modules.mkdir(parents=True)
    for source in modules.iterdir():
        if re.split(r'[.-]', source.name, 1)[0] not in PYTHON_MODULES:
            continue
        if source.is_dir():
            copy_tree(source, bundled_modules / source.name, IGNORE_PYTHON)
        else:
            shutil.copy2(source, bundled_modules / source.name)

    share = usr / 'share'
    copy_tree(Path('/usr/share/glib-2.0/schemas'), share / 'glib-2.0/schemas')
    copy_tree(Path('/usr/share/mime'), share / 'mime')
    copy_tree(Path('/usr/share/icons/Adwaita'), share / 'icons/Adwaita')
    copy_tree(Path('/usr/share/icons/hicolor'), share / 'icons/hicolor')
    copy_tree(host_lib / 'girepository-1.0', lib / 'girepository-1.0')
    if (typelibs := Path('/usr/lib/girepository-1.0')).is_dir():
        copy_tree(typelibs, usr / 'lib/girepository-1.0')
    certificate = share / 'gtksnitch/ca-certificates.crt'
    certificate.parent.mkdir()
    shutil.copy2('/etc/ssl/certs/ca-certificates.crt', certificate)

    gio_module = lib / 'gio/modules/libgiognutls.so'
    gio_module.parent.mkdir(parents=True)
    shutil.copy2(host_lib / 'gio/modules' / gio_module.name, gio_module)
    subprocess.run(['gio-querymodules', gio_module.parent], check=True)
    pixbuf_loader = lib / 'pixbuf-loaders/libpixbufloader_svg.so'
    pixbuf_loader.parent.mkdir()
    shutil.copy2(host_lib / 'gdk-pixbuf-2.0/2.10.0/loaders' / pixbuf_loader.name, pixbuf_loader)
    loader_cache = subprocess.check_output([host_lib / 'gdk-pixbuf-2.0/gdk-pixbuf-query-loaders',
                                           pixbuf_loader], text=True)
    (pixbuf_loader.parent / 'loaders.cache.in').write_text(loader_cache.replace(str(root), '@APPDIR@'))

    binaries = [python, gio_module, pixbuf_loader, *(file for file in
                (usr / 'lib' / standard.name).rglob('*.so') if is_elf(file)),
                *(file for file in bundled_modules.rglob('*.so') if is_elf(file))]
    libraries = library_dependencies([*binaries, *(host_lib / name for name in GI_LIBRARIES)])
    for name in GI_LIBRARIES:
        libraries.setdefault(name, host_lib / name)
    for name, source in libraries.items():
        destination = lib / name
        shutil.copy2(source, destination)
        binaries.append(destination)
    for binary in binaries:
        relocate_elf(binary, lib)
    # Keep Debian's third-party copyright notices with the bundled runtime.
    for notice in Path('/usr/share/doc').glob('*/copyright'):
        destination = share / 'doc' / notice.relative_to('/usr/share/doc')
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(notice, destination)
    copy_tree(Path('/usr/share/common-licenses'), share / 'common-licenses')
    return triplet


def build_appimage(version, output, work, appimagetool, runtime, stage_native):
    distro = platform.freedesktop_os_release()
    if (distro.get('ID'), distro.get('VERSION_ID')) != ('debian', '13') or Path(sys.executable) != Path('/usr/bin/python3'):
        raise ValueError('Build the portable runtime on Debian 13 with /usr/bin/python3.')
    arch = platform.machine()
    if arch not in ('x86_64', 'aarch64'):
        raise ValueError(f'Unsupported AppImage architecture: {arch}.')

    root = work / 'GTKSnitch.AppDir'
    stage_native(root, dbus=False)
    triplet = stage_runtime(root)
    launcher = root / 'AppRun'
    launcher.write_text((PACKAGING / 'native/AppRun').read_text().replace('@TRIPLET@', triplet))
    launcher.chmod(0o755)
    shutil.copy2(PACKAGING / f'{APP_ID}.desktop', root / f'{APP_ID}.desktop')
    icon = root / f'{APP_ID}.svg'
    shutil.copy2(PACKAGING / icon.name, icon)
    (root / '.DirIcon').symlink_to(icon.name)
    shutil.copy2(PACKAGING / 'native/appimage-launch.py', root / 'usr/lib/gtksnitch/appimage-launch.py')
    artifact = work / f'GTKSnitch-{version}-{arch}.AppImage'
    subprocess.run([appimagetool, '--runtime-file', runtime, root, artifact], check=True,
                   env=dict(os.environ, APPIMAGE_EXTRACT_AND_RUN='1', ARCH=arch))
    shutil.copy2(artifact, output / artifact.name)
