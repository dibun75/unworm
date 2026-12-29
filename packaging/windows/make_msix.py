#!/usr/bin/env python3
"""Build Unworm.msix from unworm.exe, on any system (no Windows SDK needed).

The package is left unsigned: the Microsoft Store signs it on submission.
An MSIX is a zip holding the files, AppxManifest.xml, AppxBlockMap.xml
(SHA-256 of every 64 KiB block of every file) and [Content_Types].xml.

    make_msix.py unworm.exe Unworm.msix

The version is the one in Cargo.toml, with .0 added.
"""

import base64
import hashlib
import os
import re
import sys
import zipfile
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
BLOCK = 64 * 1024


def workspace_version():
    with open(os.path.join(ROOT, "Cargo.toml"), encoding="utf-8") as f:
        m = re.search(r'^version\s*=\s*"(\d+)\.(\d+)\.(\d+)"', f.read(), re.M)
    return f"{m[1]}.{m[2]}.{m[3]}.0"


def manifest():
    with open(os.path.join(HERE, "AppxManifest.xml"), encoding="utf-8") as f:
        # The comment at the top names the placeholder too.
        return f.read().replace('Version="{VERSION}"', f'Version="{workspace_version()}"').encode("utf-8")


def block_map(entries, zf):
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" '
           'HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">']
    for name, data in entries:
        info = zf.getinfo(name)
        lfh = 30 + len(info.filename.encode("utf-8")) + len(info.extra)
        out.append(f'<File Name={quoteattr(name.replace("/", chr(92)))} Size="{len(data)}" LfhSize="{lfh}">')
        for i in range(0, len(data), BLOCK):
            digest = base64.b64encode(hashlib.sha256(data[i:i + BLOCK]).digest()).decode()
            out.append(f'<Block Hash="{digest}"/>')
        out.append("</File>")
    out.append("</BlockMap>")
    return "\n".join(out).encode("utf-8")


CONTENT_TYPES = b"""<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="exe" ContentType="application/x-msdownload"/>
<Default Extension="png" ContentType="image/png"/>
<Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml"/>
<Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/>
</Types>"""


def build(exe, out):
    with open(exe, "rb") as f:
        entries = [("unworm.exe", f.read())]
    # Rendered from packaging/windows/unworm.svg.
    for name in ("Square44x44Logo", "Square150x150Logo", "StoreLogo"):
        with open(os.path.join(HERE, "Assets", name + ".png"), "rb") as f:
            entries.append((f"Assets/{name}.png", f.read()))
    entries.append(("AppxManifest.xml", manifest()))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:
        for name, data in entries:
            zf.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data)
        zf.writestr(zipfile.ZipInfo("AppxBlockMap.xml", date_time=(2026, 1, 1, 0, 0, 0)), block_map(entries, zf))
        zf.writestr(zipfile.ZipInfo("[Content_Types].xml", date_time=(2026, 1, 1, 0, 0, 0)), CONTENT_TYPES)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    build(sys.argv[1], sys.argv[2])
    print(f"wrote {sys.argv[2]}")
