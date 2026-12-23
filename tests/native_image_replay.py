"""Replay a complete LINK response with tiny x64 objects and a stand-in linker."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from native_link_symbols import library, object_bytes


ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location('image_replay', ROOT / 'scripts/native-image-replay.py')
R = module_from_spec(spec)
spec.loader.exec_module(R)


def digest(data):
    return dict(size=len(data), sha256=sha256(data).hexdigest())


def reference(path):
    return dict(path=str(path), digest=digest(path.read_bytes()))


def checked(ref):
    path = Path(ref['path'])
    if reference(path)['digest'] != ref['digest']:
        raise ValueError('Input changed')
    return path


class ImageReplay(unittest.TestCase):
    def write(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return reference(path)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.work = self.folder / '.boom'
        self.work.mkdir()
        self.out = self.work / 'new'
        self.original = self.work / 'boom-vm-entry.exe'
        self.kernel = self.write('kernel32.lib', library())
        self.linker = self.write('link.exe', b'test fixture')
        entry = self.write('entry.obj', object_bytes([('boom_process_entry', 1), ('Api', 0)]))
        stack = self.write('stack.obj', object_bytes([(R.SYMBOLS.STACK_HELPER, 1)]))
        link = R.SYMBOLS.LINK
        self.lines = [*link.PREFIXES['native'], *link.native_manifest_options(),
                      f'/OUT:"{self.original}"', f'"{entry["path"]}"', f'"{self.kernel["path"]}"',
                      '/EXPORT:boom_process_entry', '/NOEXP', '/NOIMPLIB', '/CGTHREADS:1',
                      f'"{stack["path"]}"', f'/MAP:"{self.original.with_suffix(".map")}"']
        self.payload = b'test image'
        self.build = dict(verified=True, inputs_before_after_equal=True, full_candidate_link=True,
                          diagnostic_only=False, objects=[entry, stack], guard_plan='original',
                          inputs=[entry, stack], windows_application_manifest=reference(link.ENTRY_MANIFEST),
                          current_link_map=dict(path=str(self.original.with_suffix('.map'))),
                          EXE=dict(path=str(self.original), digest=digest(self.payload)), export_count=1)
        self.toolchain = dict(self.build, inputs=[self.kernel, self.linker])
        self.response()
        self.runs = 0

    def response(self):
        raw = ('\n'.join(self.lines) + '\n').encode()
        self.build['link_response'] = self.write('old.rsp', raw)

    def linker_run(self, command, **kwargs):
        self.runs += 1
        self.assertEqual(command, [self.linker['path'], '@' + str(self.out / 'link.rsp')])
        self.assertEqual(kwargs['creationflags'], 0x08000000)
        self.assertFalse({'LINK', '_LINK_'} & kwargs['env'].keys())
        response = (self.out / 'link.rsp').read_text('utf8').splitlines()
        self.assertIn(f'/OUT:"{self.out / self.original.name}"', response)
        self.assertEqual(response[-1], f'/MAP:"{self.out / "boom-vm-entry.map"}"')
        (self.out / self.original.name).write_bytes(self.payload)
        return SimpleNamespace(returncode=0)

    def replay(self):
        proc = SimpleNamespace(CREATE_NO_WINDOW=0x08000000, DEVNULL=-3, STDOUT=-2, run=self.linker_run)
        with patch.object(R, '__file__', str(self.folder / 'scripts/replay.py')), \
                patch.object(R, 'subprocess', proc), \
                patch.object(R.ENTRY, 'native_link_environment', return_value={'LINK': 'x', '_LINK_': 'y'}):
            return R.rebuild(self.build, self.toolchain, self.out, checked=checked)

    def test_missing_old_image_with_separately_recorded_toolchain(self):
        result = self.replay()
        self.assertEqual(result['EXE']['digest'], self.build['EXE']['digest'])
        self.assertEqual(result['inventory']['objects'], 2)
        self.assertEqual(self.runs, 1)
        self.assertFalse(result['executed'] or self.original.exists())

    def test_original_and_index_are_untouched(self):
        self.original.write_bytes(b'previous image')
        self.original.with_suffix('.map').write_bytes(b'previous index')
        self.replay()
        self.assertEqual(self.original.read_bytes(), b'previous image')
        self.assertEqual(self.original.with_suffix('.map').read_bytes(), b'previous index')

    def test_changed_object(self):
        Path(self.build['objects'][0]['path']).write_bytes(b'changed')
        self.assertRaisesRegex(ValueError, 'Input changed', self.replay)
        self.assertEqual(self.runs, 0)

    def test_failed_link(self):
        self.linker_run = lambda *args, **kwargs: SimpleNamespace(returncode=1)
        self.assertRaisesRegex(ValueError, 'relink failed', self.replay)

    def test_changed_determinism_flags(self):
        self.lines.remove('/BREPRO')
        self.response()
        self.assertRaisesRegex(ValueError, 'response boundaries', self.replay)
        self.assertEqual(self.runs, 0)

    def test_changed_library_pin(self):
        self.build['inputs'].append(dict(self.kernel, digest=digest(b'other SDK')))
        self.assertRaisesRegex(ValueError, 'differs from recorded', self.replay)

    def test_no_unrecorded_library(self):
        self.toolchain['inputs'].remove(self.kernel)
        self.assertRaisesRegex(ValueError, 'Unrecorded', self.replay)

    def test_ambiguous_linker(self):
        self.toolchain['inputs'].append(self.linker)
        self.assertRaisesRegex(ValueError, 'single recorded linker', self.replay)

    def test_manifests_must_match(self):
        self.build['windows_application_manifest'] = self.kernel
        self.assertRaisesRegex(ValueError, 'entry manifest', self.replay)

    def test_diagnostic_input_is_rejected(self):
        self.build['diagnostic_only'] = True
        self.assertRaisesRegex(ValueError, 'verified native link', self.replay)

    def test_existing_destination(self):
        self.out.mkdir()
        self.assertRaisesRegex(ValueError, 'fresh directory', self.replay)
        self.assertFalse(list(self.out.iterdir()))

    def test_outside_local_build_area(self):
        self.out = self.folder / 'elsewhere'
        self.assertRaisesRegex(ValueError, 'fresh directory', self.replay)
        self.assertFalse(self.out.exists())

    def test_output_size(self):
        self.payload += b'x'
        self.assertRaisesRegex(ValueError, 'Unexpected rebuilt', self.replay)

    def test_output_digest(self):
        self.payload = b'x' * len(self.payload)
        self.assertRaisesRegex(ValueError, 'differs from recorded executable', self.replay)

    def test_input_changed_while_linking(self):
        link = self.linker_run

        def modify(*args, **kwargs):
            result = link(*args, **kwargs)
            Path(self.linker['path']).write_bytes(b'other')
            return result

        self.linker_run = modify
        self.assertRaisesRegex(ValueError, 'Input changed', self.replay)
        self.assertEqual(self.runs, 1)


if __name__ == '__main__':
    unittest.main()
