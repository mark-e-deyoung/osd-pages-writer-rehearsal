import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('artifact', Path(__file__).with_name('safe-public-artifact.py'))
artifact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifact)


def bundle(extra=(), omit=()):
    content = {'index.html': b'<main>qualified fixture</main>', '404.html': b'<main>qualified fixture</main>',
               'version.json': b'{"version":"0.4.0"}', '.nojekyll': b'',
               'LICENSE.txt': b'Fixture notice', 'THIRD_PARTY_NOTICES.txt': b'Fixture third-party notice'}
    for name in omit:
        content.pop(name)
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.GNU_FORMAT) as archive:
        root = tarfile.TarInfo('./')
        root.type = tarfile.DIRTYPE
        root.mode = 0o755
        archive.addfile(root)
        for name, data in content.items():
            entry = tarfile.TarInfo('./' + name)
            entry.mode = 0o644
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        for entry, data in extra:
            archive.addfile(entry, io.BytesIO(data))
    return gzip.compress(out.getvalue(), mtime=0)


def zip_artifact(tar=None, extra=(), duplicate=False):
    tar = tar if tar is not None else bundle()
    receipt = json.dumps({'bundleSha256': hashlib.sha256(tar).hexdigest()}).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        archive.writestr('osd-spa.tar.gz', tar)
        archive.writestr('PUBLIC-BUILD-RECEIPT.json', receipt)
        for name, data in extra:
            archive.writestr(name, data)
        if duplicate:
            archive.writestr('osd-spa.tar.gz', tar)
    return out.getvalue()


def entry(name, kind=tarfile.REGTYPE, mode=0o644, data=b'x', linkname=''):
    item = tarfile.TarInfo(name)
    item.mode = mode
    item.type = kind
    item.linkname = linkname
    item.size = len(data) if kind == tarfile.REGTYPE else 0
    return item, data if kind == tarfile.REGTYPE else b''


class SafeArtifactTests(unittest.TestCase):
    def test_roundtrip_exact_bytes_and_notice_inventory(self):
        archive_bytes = zip_artifact()
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / 'artifact.zip'
            archive_path.write_bytes(archive_bytes)
            destination = Path(directory) / 'payload'
            result = artifact.materialize(archive_path, destination)
            self.assertEqual(result['archiveSha256'], hashlib.sha256(archive_bytes).hexdigest())
            self.assertEqual((destination / 'site/index.html').read_bytes(), b'<main>qualified fixture</main>')
            self.assertEqual(len(json.loads((destination / 'SITE-INVENTORY.json').read_bytes())), 6)
            with self.assertRaises(ValueError):
                artifact.materialize(archive_path, destination)

    def test_path_escapes_and_control_paths_rejected_without_writes(self):
        names = ['../escape', '/escape', '././escape', 'a/../escape', 'a//b', 'a\\b', 'C:escape',
                 '.github/workflows/evil.yml', '.git/config', 'AGENTS.md', 'README.md', 'CNAME',
                 'PUBLIC-DEPLOYMENT-RECEIPT.json', 'assets/.hidden', 'assets/\nname']
        for name in names:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                archive_path = Path(directory) / 'artifact.zip'
                archive_path.write_bytes(zip_artifact(bundle(extra=[entry(name)])))
                destination = Path(directory) / 'payload'
                with self.assertRaises(ValueError):
                    artifact.materialize(archive_path, destination)
                self.assertFalse(destination.exists())

    def test_symlink_hardlink_fifo_device_and_executable_are_refused(self):
        for kind in [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                artifact.unpack_bundle(bundle(extra=[entry('asset', kind=kind, linkname='outside')]))
        for mode in [0o755, 0o4755, 0o2664, 0o1644]:
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                artifact.unpack_bundle(bundle(extra=[entry('asset', mode=mode)]))

    def test_duplicate_normalized_path_and_file_parent_collision(self):
        for extra in [[entry('index.html')], [entry('assets'), entry('assets/code.js')]]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                artifact.unpack_bundle(bundle(extra=extra))

    def test_required_licenses_and_transport_files(self):
        for name in artifact.REQUIRED:
            with self.subTest(name=name), self.assertRaises(ValueError):
                artifact.unpack_bundle(bundle(omit=[name]))

    def test_zip_slip_duplicates_and_special_files(self):
        for extra in [[('../escape', b'x')], [('site/index.html', b'x')]]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                artifact.unpack_zip(zip_artifact(extra=extra))
        with self.assertWarns(UserWarning):
            duplicate = zip_artifact(duplicate=True)
        with self.assertRaises(ValueError):
            artifact.unpack_zip(duplicate)
        for mode in [stat.S_IFLNK | 0o777, stat.S_IFREG | 0o755]:
            out = io.BytesIO()
            with zipfile.ZipFile(out, 'w') as archive:
                file = zipfile.ZipInfo('osd-spa.tar.gz')
                file.external_attr = mode << 16
                archive.writestr(file, bundle())
                archive.writestr('PUBLIC-BUILD-RECEIPT.json', b'{}')
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                artifact.unpack_zip(out.getvalue())

    def test_bad_bundle_hash_does_not_materialize(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr('osd-spa.tar.gz', bundle())
            archive.writestr('PUBLIC-BUILD-RECEIPT.json', b'{"bundleSha256":"wrong"}')
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / 'artifact.zip'
            archive_path.write_bytes(out.getvalue())
            destination = Path(directory) / 'payload'
            with self.assertRaises(ValueError):
                artifact.materialize(archive_path, destination)
            self.assertFalse(destination.exists())

    def test_archive_symlink_or_hardlink_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'artifact.zip'
            source.write_bytes(zip_artifact())
            linked = Path(directory) / 'linked.zip'
            linked.symlink_to(source)
            with self.assertRaises(ValueError):
                artifact.materialize(linked, Path(directory) / 'symlink-output')
            linked.unlink()
            linked.hardlink_to(source)
            with self.assertRaises(ValueError):
                artifact.materialize(linked, Path(directory) / 'hardlink-output')


if __name__ == '__main__':
    unittest.main()
