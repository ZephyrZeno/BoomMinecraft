"""Exercise the build volume with an isolated directory in place of a second drive."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('volume', ROOT / 'scripts/assembly-build-volume.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


class VolumeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.stage = self.base / 'checkout' / '.boom' / 'test-build'
        self.stage.mkdir(parents=True)
        self.drive = Path(self.base.anchor)
        self.enterContext(patch.object(V, 'ROOT', self.stage.parents[1]))
        self.real_paths = V.paths
        self.index = self.stage / V.INDEX
        self.output = self.base / 'volume' / '.boom' / self.stage.name

        def paths(stage, drive):
            # Exercise the real stage, drive and alias checks without writing
            # to the drive root on a test machine.
            index, _ = self.real_paths(stage, drive)
            return index, V.plain(self.output)

        self.enterContext(patch.object(V, 'paths', paths))

    def create(self, **kwargs):
        return V.BuildVolume.create(self.stage, self.drive, **kwargs)

    def test_paths_bound_to_checkout(self):
        index, folder = self.real_paths(self.stage, self.drive)
        self.assertEqual(index, self.index)
        self.assertEqual(folder.name, self.stage.name)
        self.assertEqual(folder.parent.parent.name, '.boom')
        self.assertTrue(folder.is_relative_to(self.drive / 'BoomMinecraft'))
        with patch.object(V, 'ROOT', self.base):
            with self.assertRaises(ValueError):
                self.real_paths(self.stage, self.drive)

    def test_invalid_stage_and_drive(self):
        for stage, drive in [(self.stage.parent, self.drive), (self.stage / 'nested', self.drive),
                             (self.stage, Path('relative')), (self.stage / '..', self.drive)]:
            with self.subTest(stage=stage, drive=drive), self.assertRaises(ValueError):
                self.real_paths(stage, drive)

    def test_low_space_fails_before_creating_either_file(self):
        for limit in (-1, True, 1 << 100):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.create(minimum_bytes=limit)
            self.assertFalse(self.output.exists())
            self.assertFalse(self.index.exists())

    def test_reopen_requires_matching_receipts(self):
        original = self.create()
        reopened = V.BuildVolume(self.stage, self.drive)
        self.assertEqual(original.directory, reopened.directory)
        original.owner.write_text('{}', encoding='utf8')
        with self.assertRaises(ValueError):
            V.BuildVolume(self.stage, self.drive)

    def test_coordinated_receipts_cannot_redirect_the_output(self):
        volume = self.create()
        record = json.loads(volume.index.read_bytes())
        record['directory'] = str(self.base / 'other')
        for path in (volume.index, volume.owner):
            path.write_text(json.dumps(record), encoding='utf8')
        with self.assertRaises(ValueError):
            V.BuildVolume(self.stage, self.drive)
        self.assertFalse((self.base / 'other').exists())

    def test_existing_directory_is_never_adopted(self):
        self.output.mkdir(parents=True)
        with self.assertRaises(FileExistsError):
            self.create()
        self.assertFalse(self.index.exists())
        self.assertFalse(any(self.output.iterdir()))

    def test_repeated_allocation_cannot_replace_the_index(self):
        volume = self.create()
        initial = volume.index.read_bytes()
        with self.assertRaises(FileExistsError):
            self.create()
        self.assertEqual(volume.index.read_bytes(), initial)

    def test_relative_names_and_immutable_files(self):
        volume = self.create()
        for name in ('', '../out', self.base, 'a/../b', 'a:b', 'output.', V.OWNER, V.OWNER.upper()):
            with self.subTest(name=name), self.assertRaises(ValueError):
                volume.path(name)
        obj = volume.write('native/test.obj', b'\x00\xff')
        with self.assertRaises(FileExistsError):
            volume.write('native/test.obj', b'changed')
        self.assertEqual(obj.read_bytes(), b'\x00\xff')
        self.assertEqual(volume.write('body.asm', 'end\n').read_bytes(), b'end\n')
        data = {'name': '原版', 'linked': True}
        self.assertEqual(json.loads(volume.write('proof.json', data).read_bytes()), data)

    def test_link_in_subdirectory_is_rejected(self):
        volume = self.create()
        external = self.base / 'external'
        external.mkdir()
        redirect = volume.directory / 'nested'
        if os.name == 'nt':
            import _winapi
            _winapi.CreateJunction(str(external), str(redirect))
            self.assertTrue(redirect.is_junction())
        else:
            os.symlink(external, redirect, target_is_directory=True)
        try:
            with self.assertRaises(ValueError):
                volume.write('nested/data.bin', b'x')
        finally:
            if os.name == 'nt':
                redirect.rmdir()
            else:
                redirect.unlink()
        self.assertFalse(any(external.iterdir()))

    def test_dll_copy_is_an_independent_verified_file(self):
        volume = self.create()
        source = self.stage / 'runtime.dll'
        data = b'runtime fixture bytes'
        source.write_bytes(data)
        with self.assertRaises(ValueError):
            volume.copy_verified('image/runtime.dll', source, '0' * 64)
        self.assertFalse(volume.path('image/runtime.dll').exists())
        digest = hashlib.sha256(data).hexdigest()
        destination = volume.copy_verified('image/runtime.dll', source, digest)
        self.assertEqual(destination.read_bytes(), data)
        self.assertFalse(os.path.samefile(source, destination))
        with self.assertRaises(FileExistsError):
            volume.copy_verified('image/runtime.dll', source, digest)


if __name__ == '__main__':
    unittest.main()
