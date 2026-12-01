"""Relocate the GdkPixbuf loader cache for this AppImage mount."""

import json
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory


library = Path(sys.argv.pop(1))
appdir = library.parents[2]
loader_file = library / 'pixbuf-loaders/loaders.cache.in'
# The loader and interpreter already read these paths. Leave host child processes independent.
for variable in ('LD_LIBRARY_PATH', 'PYTHONHOME', 'PYTHONPATH', 'PYTHONNOUSERSITE'):
    os.environ.pop(variable, None)
with TemporaryDirectory(prefix='gtksnitch-pixbuf-') as directory:
    cache = Path(directory) / 'loaders.cache'
    escaped = json.dumps(str(appdir), ensure_ascii=False)[1:-1]
    cache.write_text(loader_file.read_text().replace('@APPDIR@', escaped))
    os.environ['GDK_PIXBUF_MODULE_FILE'] = str(cache)
    runpy.run_module('gtksnitch', run_name='__main__', alter_sys=True)
