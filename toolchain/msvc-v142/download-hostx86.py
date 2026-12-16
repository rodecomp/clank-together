"""Acquire the pinned v142 x86-host/x86-target compiler (for wibo) from Microsoft's VS manifest."""
import hashlib
import io
import json
import pathlib
import urllib.request
import zipfile

MANIFEST = 'https://download.visualstudio.microsoft.com/download/pr/e2324e87-3765-4b14-85e5-1234d99f6254/fb642c3f891b70947e0152275e1722ffb3cca7e8700eea0f0fa0f3a7645584cc/VisualStudio.vsman'
root = pathlib.Path('toolchain')
packages = json.load(urllib.request.urlopen(MANIFEST))['packages']

for suffix in ['Tools.HostX86.TargetX86.base', 'Tools.HostX86.TargetX86.Res.base']:
    package = next(p for p in packages if p['id'].lower() == ('Microsoft.VC.14.29.16.11.' + suffix).lower()
                   and p.get('language') in (None, 'en-US'))
    for payload in package['payloads']:
        data = urllib.request.urlopen(payload['url'].replace(' ', '%20')).read()
        if hashlib.sha256(data).hexdigest().lower() != payload['sha256'].lower():
            raise RuntimeError('Checksum mismatch: ' + payload['fileName'])
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist():
                name = pathlib.PurePosixPath(entry.filename)
                if not entry.is_dir() and name.parts[0] == 'Contents':
                    if '..' in name.parts:
                        raise RuntimeError('Unsafe package path')
                    out = root.joinpath(*name.parts[1:])
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(archive.read(entry))
print('HostX86 extraction complete', flush=True)
