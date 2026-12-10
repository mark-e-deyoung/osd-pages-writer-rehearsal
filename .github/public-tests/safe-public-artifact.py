"""Materialize inert public release data; never run candidate code or tar extractall."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import zipfile

MAX_ARCHIVE = 32 * 1024 * 1024
MAX_TAR = 64 * 1024 * 1024
MAX_FILES = 4096
RESERVED = {'.git', '.github', 'AGENTS.md', 'README.md', 'CNAME', 'PUBLIC-DEPLOYMENT-RECEIPT.json'}
REQUIRED = {'index.html', '404.html', 'version.json', '.nojekyll', 'LICENSE.txt', 'THIRD_PARTY_NOTICES.txt'}


def fail(message):
    raise ValueError('safe artifact: ' + message)


def safe_path(raw, directory=False):
    if raw in ('.', './') and directory:
        return ''
    name = raw[2:] if raw.startswith('./') else raw
    if directory and name.endswith('/'):
        name = name[:-1]
    if not name or len(name) > 240 or '\\' in name or ':' in name:
        fail('invalid path')
    parts = name.split('/')
    if any(not part or part in ('.', '..') or any(ord(c) < 32 or ord(c) > 126 for c in part) for part in parts):
        fail('path escape or unsupported path encoding')
    if parts[0] in RESERVED or any(part.startswith('.') and not (len(parts) == 1 and part == '.nojekyll') for part in parts):
        fail('reserved or hidden path')
    return name


def unpack_zip(raw):
    if len(raw) > MAX_ARCHIVE:
        fail('artifact archive too large')
    expected = {'osd-spa.tar.gz': MAX_ARCHIVE, 'PUBLIC-BUILD-RECEIPT.json': 65536}
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        if len(infos) != len(expected):
            fail('unexpected artifact ZIP inventory')
        for info in infos:
            name = info.filename
            mode = info.external_attr >> 16
            if name not in expected or name in files or info.is_dir():
                fail('unexpected or duplicate ZIP path')
            if info.flag_bits & 1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                fail('encrypted or unsupported ZIP entry')
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG) or mode & 0o111:
                fail('ZIP special file or executable metadata')
            if info.file_size > expected[name]:
                fail('ZIP entry too large')
            with archive.open(info) as source:
                content = source.read(expected[name] + 1)
            if len(content) != info.file_size or len(content) > expected[name]:
                fail('ZIP content size mismatch')
            files[name] = content
    if set(files) != set(expected):
        fail('missing artifact ZIP entry')
    return files


def unpack_bundle(raw):
    if len(raw) > MAX_ARCHIVE:
        fail('bundle too large')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
        tar_bytes = compressed.read(MAX_TAR + 1)
    if len(tar_bytes) > MAX_TAR:
        fail('expanded bundle too large')
    files = {}
    seen = set()
    directories = set()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode='r:') as archive:
        for member in archive:
            if len(seen) >= MAX_FILES:
                fail('too many archive entries')
            if not member.isdir() and not member.isreg():
                fail('links and special archive entries are forbidden')
            if member.pax_headers or member.issparse() or member.linkname:
                fail('extended or sparse metadata is forbidden')
            name = safe_path(member.name, member.isdir())
            if name in seen:
                fail('duplicate normalized archive path')
            seen.add(name)
            if member.mode & (0o7000 | (0 if member.isdir() else 0o111)):
                fail('special or executable permissions')
            if member.isdir():
                if member.size:
                    fail('directory contains payload')
                directories.add(name)
                continue
            if member.size < 0 or member.size > MAX_TAR:
                fail('invalid member size')
            source = archive.extractfile(member)
            if source is None:
                fail('missing regular-file bytes')
            content = source.read(member.size + 1)
            if len(content) != member.size:
                fail('short member content')
            files[name] = content
    for name in seen:
        parts = name.split('/')
        if any('/'.join(parts[:index]) in files for index in range(1, len(parts))):
            fail('file/directory path collision')
    if not REQUIRED.issubset(files):
        fail('required site payload or notices missing')
    if files['index.html'] != files['404.html'] or files['.nojekyll'] != b'':
        fail('invalid static Pages transport files')
    return files


def write_files(target, files):
    target.mkdir(mode=0o700)
    for name, content in sorted(files.items()):
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(content)


def materialize(archive_path, target):
    archive_path = Path(archive_path)
    target = Path(target)
    info = archive_path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_ARCHIVE:
        fail('archive is not a bounded independent regular file')
    if target.exists() or target.is_symlink() or not target.parent.is_dir():
        fail('output must be a fresh directory in an existing parent')
    archive_bytes = archive_path.read_bytes()
    artifact = unpack_zip(archive_bytes)
    receipt = json.loads(artifact['PUBLIC-BUILD-RECEIPT.json'])
    bundle = artifact['osd-spa.tar.gz']
    if receipt.get('bundleSha256') != hashlib.sha256(bundle).hexdigest():
        fail('inner bundle digest differs from build receipt')
    site = unpack_bundle(bundle)
    # Nothing is written until the complete inert archive has passed validation.
    target.mkdir(mode=0o700)
    write_files(target / 'artifact', artifact)
    write_files(target / 'site', site)
    inventory = [{'path': name, 'bytes': len(content), 'sha256': hashlib.sha256(content).hexdigest()}
                 for name, content in sorted(site.items())]
    (target / 'SITE-INVENTORY.json').write_text(json.dumps(inventory, indent=2) + '\n')
    return {'files': len(site), 'bytes': sum(map(len, site.values())),
            'archiveSha256': hashlib.sha256(archive_bytes).hexdigest(),
            'bundleSha256': hashlib.sha256(bundle).hexdigest()}


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: safe-public-artifact.py ARCHIVE.zip FRESH_OUTPUT_DIRECTORY')
    print(json.dumps(materialize(sys.argv[1], sys.argv[2])))
