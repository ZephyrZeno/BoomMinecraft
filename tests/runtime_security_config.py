"""Small file-boundary fixtures for staging original runtime security config."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('runtime_security_config_fixture_API', ROOT / 'scripts/stage-runtime-security-config.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


class RuntimeSecurityConfigTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=ROOT / '.boom', prefix='security-config-test-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.jdk, self.home = self.root / 'source-jdk', self.root / 'runtime-home'
        for path in (self.jdk / 'conf/security', self.jdk / 'lib', self.home / 'lib'):
            path.mkdir(parents=True, exist_ok=True)
        (self.jdk / 'release').write_bytes(b'JAVA_VERSION="21-fixture"\n')
        self.modules = b'small-original-module-image-fixture\x00\x01'
        (self.jdk / 'lib/modules').write_bytes(self.modules)
        (self.home / 'lib/modules').write_bytes(self.modules)
        self.config = b'# exact original bytes\r\nsecurity.provider.1=Fixture\r\n'
        (self.jdk / API.RESOURCE).write_bytes(self.config)
        self.output = self.root / 'receipt-a'
        self.target = self.home / API.RESOURCE
        self.locks = dict(release_sha256=hashlib.sha256((self.jdk / 'release').read_bytes()).hexdigest(),
            modules_sha256=hashlib.sha256(self.modules).hexdigest())

    def stage(self, **kwargs):
        return API.stage(self.jdk, self.home, self.output, **dict(self.locks, **kwargs))

    def test_exact_original_bytes_and_both_image_identities_are_recorded(self):
        result = self.stage()
        self.assertEqual(self.target.read_bytes(), self.config)
        self.assertEqual(result['source_inputs_before'], result['source_inputs_after'])
        self.assertEqual(result['runtime_modules_before']['digest'], result['source_inputs_before'][1]['digest'])
        self.assertEqual(result['runtime_modules_after'], result['runtime_modules_before'])
        self.assertTrue(result['created_new_file'])
        self.assertTrue(json.loads((self.output / 'receipt.json').read_text())['verified'])
        self.assertFalse(result['additional_policy_or_cacerts_staged'])
        self.assertFalse(result['VM_properties_or_Java_modified'])

    def test_identical_existing_file_is_reused_without_overwrite(self):
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(self.config)
        before = self.target.stat()
        result = self.stage()
        after = self.target.stat()
        self.assertFalse(result['created_new_file'])
        self.assertTrue(result['identical_existing_file_reused'])
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))

    def test_different_existing_file_is_preserved_and_rejected(self):
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(b'other configuration')
        with self.assertRaisesRegex(ValueError, 'will not be overwritten'):
            self.stage()
        self.assertEqual(self.target.read_bytes(), b'other configuration')
        self.assertFalse(self.output.exists())

    def test_wrong_runtime_image_is_rejected_before_creating_configuration(self):
        (self.home / 'lib/modules').write_bytes(b'not the original image')
        with self.assertRaisesRegex(ValueError, 'Source and runtime lib/modules differ'):
            self.stage()
        self.assertFalse(self.target.exists())
        self.assertFalse(self.output.exists())

    def test_wrong_explicit_release_lock_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'release differs from explicit lock'):
            self.stage(release_sha256='0' * 64)
        self.assertFalse(self.target.exists())

    def test_wrong_explicit_modules_lock_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'modules differ from explicit lock'):
            self.stage(modules_sha256='0' * 64)
        self.assertFalse(self.target.exists())

    def test_non_output_project_target_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Destination must be below project'):
            API.stage(self.jdk, ROOT / 'tests', self.output, **self.locks)
        self.assertFalse(self.output.exists())

    def test_receipt_destination_outside_output_roots_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Destination must be below project'):
            API.stage(self.jdk, self.home, ROOT / 'tests/security-config-receipt', **self.locks)
        self.assertFalse(self.target.exists())

    def test_existing_receipt_directory_is_rejected(self):
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, 'fresh directory'):
            self.stage()
        self.assertFalse(self.target.exists())

    def test_source_configuration_change_during_copy_does_not_get_success_receipt(self):
        original = API.shutil.copyfileobj
        def change(source, target, length):
            original(source, target, length)
            (self.jdk / API.RESOURCE).write_bytes(b'changed source during stage')
        with mock.patch.object(API.shutil, 'copyfileobj', side_effect=change):
            with self.assertRaisesRegex(ValueError, 'inputs changed during staging'):
                self.stage()
        self.assertFalse((self.output / 'receipt.json').exists())
        failure = json.loads((self.output / 'first-failure.json').read_text())
        self.assertFalse(failure['verified'])
        self.assertFalse(failure['existing_file_overwritten'])

    def test_runtime_image_change_during_copy_is_rejected(self):
        original = API.shutil.copyfileobj
        def change(source, target, length):
            original(source, target, length)
            (self.home / 'lib/modules').write_bytes(b'changed runtime during stage')
        with mock.patch.object(API.shutil, 'copyfileobj', side_effect=change):
            with self.assertRaisesRegex(ValueError, 'inputs changed during staging'):
                self.stage()
        self.assertFalse((self.output / 'receipt.json').exists())

    def test_escaping_directory_junction_or_symlink_is_rejected(self):
        link = self.home / 'conf'
        if os.name == 'nt':
            result = subprocess.run(['cmd', '/d', '/c', 'mklink', '/J', str(link), str(ROOT.parent)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.addCleanup(lambda: os.rmdir(link))
        else:
            link.symlink_to(ROOT.parent, target_is_directory=True)
            self.addCleanup(link.unlink)
        with self.assertRaisesRegex(ValueError, 'symlink or junction'):
            self.stage()
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
