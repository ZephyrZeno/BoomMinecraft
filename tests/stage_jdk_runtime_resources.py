"""Isolated real-file fixtures for JDK resource staging; no game/JVM execution."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = ROOT / 'scripts/stage-jdk-runtime-resources.py'
spec = importlib.util.spec_from_file_location('jdk_resource_prototype', TOOL)
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)
FIXTURES = ROOT / '.boom/jdk-runtime-resource-fixtures'
CLI_OBSERVATIONS = []


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return API.artifact(path)


class Fixture:
    def __init__(self):
        FIXTURES.mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix='owned-', dir=FIXTURES))
        self.jdk = self.root / 'source-jdk'
        self.home = self.root / 'runtime 运行时-😀'
        self.meta = self.root / 'metadata'
        self.junctions = []
        for path in (self.jdk / 'lib', self.home / 'lib', self.meta):
            path.mkdir(parents=True)
        self.modules = b'fixture-source-module-image-with-header-budget\x00\x01'
        self.data = {'lib/tzdb.dat': b'\x01\x00\x04TZDB\x00fixture-rules\x00\xff\x10',
            'lib/tzmappings': b'# original fixture mapping\r\nChina Standard Time:001:Asia/Shanghai:\r\n'}
        (self.jdk / 'release').write_bytes(b'JAVA_VERSION="21.0.fixture"\nOS_NAME="Windows"\n')
        (self.jdk / 'lib/modules').write_bytes(self.modules)
        (self.home / 'lib/modules').write_bytes(self.modules)
        for relative, raw in self.data.items():
            (self.jdk / relative).write_bytes(raw)
        (self.meta / 'owner.asm').write_bytes(b'; fixture source accepted by caller, not assembled\n')
        (self.meta / 'owner.obj').write_bytes(b'opaque-fixture-accepted-owner-object\x00')
        (self.meta / 'properties.obj').write_bytes(b'opaque-fixture-accepted-frozen-properties-object\x00')
        try:
            self.seal()
        except BaseException:
            self.cleanup()
            raise

    def seal(self, *, home=None, property_home=None, summary_home=None, model_updates=None):
        home = str(self.home) if home is None else home
        property_home = home if property_home is None else property_home
        summary_home = home if summary_home is None else summary_home
        index = self.meta / 'properties.zip'
        with zipfile.ZipFile(index, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('vm.jsonl', json.dumps(dict(name='java.home', key_literal=1, value_literal=2)) + '\n')
            archive.writestr('strings.jsonl', ''.join(json.dumps(row) + '\n' for row in [
                dict(id=1, utf16=API.utf16('java.home')), dict(id=2, utf16=API.utf16(property_home))]))
        modules_ref = API.artifact(self.jdk / 'lib/modules')
        self.catalog_ref = save(self.meta / 'catalog.json', dict(schema=1, image=modules_ref))
        properties_ref = API.artifact(index)
        self.properties_object = API.artifact(self.meta / 'properties.obj')
        self.base_ref = save(self.meta / 'summary.json', dict(frames=dict(original_system_catalog=self.catalog_ref),
            properties=dict(index=properties_ref, vm_profile=dict(java_home=summary_home),
                units=[dict(object=self.properties_object)])))
        key = str(Path(home) / 'lib/modules')
        model = dict(schema=1, kind='native_main_jimage_process_owner_source',
            original_system_catalog=self.catalog_ref, original_modules_image=modules_ref,
            original_properties_index=properties_ref, java_home=home,
            exact_modules_key=key, exact_modules_UTF16=API.utf16(key), expected_modules_bytes=len(self.modules))
        model.update(model_updates or {})
        self.model_ref = save(self.meta / 'model.json', model)
        self.source_ref = save(self.meta / 'source.json', dict(source_model=self.model_ref,
            source=API.artifact(self.meta / 'owner.asm'), base=dict(batch_summary=self.base_ref)))
        self.owner_object = API.artifact(self.meta / 'owner.obj')
        self.ver_ref = save(self.meta / 'verification.json', dict(schema=1, verified=True,
            source_record=self.source_ref, model=self.model_ref,
            source=API.artifact(self.meta / 'owner.asm'), object=self.owner_object))
        self.build_ref = save(self.meta / 'build.json', dict(verified=True, objects=[self.owner_object, self.properties_object]))

    def output(self, name='receipt-a'):
        return self.root / name

    def prepare(self, name='receipt-a'):
        return API.prepare(self.build_ref, self.ver_ref, self.output(name))

    def rewrite_build(self, edit):
        build = json.loads(Path(self.build_ref['path']).read_bytes())
        edit(build)
        self.build_ref = save(Path(self.build_ref['path']), build)

    def cleanup(self):
        for path in reversed(self.junctions):
            if os.path.lexists(path):
                os.rmdir(path)
        resolved = self.root.resolve(strict=True)
        assert resolved.is_relative_to(FIXTURES.resolve(strict=True)) and resolved != FIXTURES.resolve(strict=True)
        shutil.rmtree(self.root)


class Resources(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def tearDown(self):
        self.f.cleanup()

    def targets_absent(self):
        self.assertTrue(all(not (self.f.home / relative).exists() for relative in API.RESOURCES))

    def fails_before_copy(self, pattern, *, build=None, owner=None):
        with self.assertRaisesRegex((ValueError, FileNotFoundError, PermissionError), pattern):
            API.prepare(build or self.f.build_ref, owner or self.f.ver_ref, self.f.output())
        self.targets_absent()
        self.assertFalse(self.f.output().exists())

    def test_missing_resources_are_complete_original_bytes_with_current_graph_receipt(self):
        before = {relative: API.artifact(self.f.jdk / relative) for relative in API.RESOURCES}
        result = self.f.prepare()
        self.assertEqual(result['created_resources'], list(API.RESOURCES))
        self.assertEqual(result['reused_resources'], [])
        self.assertEqual(result['inputs_before'], result['inputs_after'])
        self.assertTrue(result['source_owner_and_property_objects_bound_to_current_build'])
        self.assertEqual(result['java_home'], str(self.f.home))
        self.assertFalse(result['native_or_JVM_executed'] or result['subprocesses_started'] or result['full_game_ready'])
        for row in result['resources']:
            relative = row['resource']
            self.assertEqual((self.f.home / relative).read_bytes(), self.f.data[relative])
            self.assertEqual(row['source'], before[relative])
            self.assertEqual(row['source']['digest'], row['target']['digest'])
            self.assertTrue(row['created'])
            self.assertIsNone(row['target_before'])
        self.assertEqual(json.loads((self.f.output() / 'receipt.json').read_bytes()), result)
        self.assertEqual(list((self.f.home / 'lib').glob('.boom-jdk-resource-*.tmp')), [])

    def test_repeat_preparation_reuses_exact_existing_files_without_writing_them(self):
        self.f.prepare()
        stats = {relative: (self.f.home / relative).stat() for relative in API.RESOURCES}
        result = self.f.prepare('receipt-b')
        self.assertEqual(result['created_resources'], [])
        self.assertEqual(result['reused_resources'], list(API.RESOURCES))
        for relative in API.RESOURCES:
            after = (self.f.home / relative).stat()
            self.assertEqual((after.st_ino, after.st_mtime_ns, after.st_ctime_ns),
                (stats[relative].st_ino, stats[relative].st_mtime_ns, stats[relative].st_ctime_ns))

    def test_one_correct_existing_resource_is_reused_and_other_is_created(self):
        relative = API.RESOURCES[0]
        (self.f.home / relative).write_bytes(self.f.data[relative])
        result = self.f.prepare()
        self.assertEqual(result['reused_resources'], [relative])
        self.assertEqual(result['created_resources'], [API.RESOURCES[1]])

    def test_conflicting_second_target_rejects_before_creating_first_and_preserves_content(self):
        path = self.f.home / API.RESOURCES[1]
        path.write_bytes(b'existing user content must stay')
        before = API.artifact(path)
        with self.assertRaisesRegex(ValueError, 'Existing different runtime resource'):
            self.f.prepare()
        self.assertEqual(API.artifact(path), before)
        self.assertFalse((self.f.home / API.RESOURCES[0]).exists())
        self.assertFalse(self.f.output().exists())

    def test_source_modules_changed_after_original_lock_are_rejected(self):
        (self.f.jdk / 'lib/modules').write_bytes(b'changed original module bytes')
        self.fails_before_copy('Artifact digest changed')

    def test_runtime_modules_from_different_jdk_are_rejected(self):
        (self.f.home / 'lib/modules').write_bytes(b'wrong runtime image')
        self.fails_before_copy('Source and runtime lib/modules differ')

    def test_mutated_source_catalog_is_rejected_by_sealed_owner_model(self):
        Path(self.f.catalog_ref['path']).write_bytes(b'{"different":true}\n')
        self.fails_before_copy('Artifact digest changed')

    def test_mutated_frozen_property_zip_is_rejected_by_model_and_summary(self):
        Path(self.f.model_ref['path']).parent.joinpath('properties.zip').write_bytes(b'changed property ZIP')
        self.fails_before_copy('Artifact digest changed')

    def test_resealed_property_zip_with_other_java_home_is_rejected(self):
        self.f.seal(property_home=str(self.f.root / 'different-runtime'))
        self.fails_before_copy('Frozen property java.home differs')

    def test_resealed_source_summary_with_other_java_home_is_rejected(self):
        self.f.seal(summary_home=str(self.f.root / 'different-runtime'))
        self.fails_before_copy('Source batch java.home differs')

    def test_owner_missing_from_current_graph_is_rejected(self):
        self.f.rewrite_build(lambda build: build['objects'].remove(self.f.owner_object))
        self.fails_before_copy('Main owner object is not uniquely bound')

    def test_duplicated_owner_binding_is_rejected(self):
        self.f.rewrite_build(lambda build: build['objects'].append(self.f.owner_object))
        self.fails_before_copy('Main owner object is not uniquely bound')

    def test_property_object_missing_from_current_graph_is_rejected(self):
        self.f.rewrite_build(lambda build: build['objects'].remove(self.f.properties_object))
        self.fails_before_copy('Frozen property objects are not bound')

    def test_changed_bound_owner_object_is_rejected(self):
        Path(self.f.owner_object['path']).write_bytes(b'changed object with same path')
        self.fails_before_copy('Artifact digest changed')

    def test_changed_owner_source_or_model_is_rejected(self):
        for relative in ('owner.asm', 'model.json'):
            with self.subTest(relative=relative):
                self.f.seal()
                (self.f.meta / relative).write_bytes(b'changed sealed owner input')
                self.fails_before_copy('Artifact digest changed')

    def test_source_record_cannot_point_at_different_accepted_model(self):
        other = self.f.meta / 'other-model.json'
        other.write_bytes(Path(self.f.model_ref['path']).read_bytes())
        source = json.loads(Path(self.f.source_ref['path']).read_bytes())
        source['source_model'] = API.artifact(other)
        source_ref = save(Path(self.f.source_ref['path']), source)
        verification = json.loads(Path(self.f.ver_ref['path']).read_bytes())
        verification['source_record'] = source_ref
        self.f.ver_ref = save(Path(self.f.ver_ref['path']), verification)
        self.fails_before_copy('source/model verification bindings differ')

    def test_wrong_explicit_build_or_verification_ref_is_rejected(self):
        for label in ('build_ref', 'ver_ref'):
            with self.subTest(label=label):
                value = json.loads(json.dumps(getattr(self.f, label)))
                value['digest']['sha256'] = '0' * 64
                self.fails_before_copy('Artifact digest changed', **({'build': value} if label == 'build_ref' else {'owner': value}))

    def test_home_outside_project_artifacts_is_rejected_before_touching_it(self):
        escaped = API.ROOT / 'tests' / ('must-not-exist-' + self.f.root.name)
        self.assertFalse(escaped.exists())
        self.f.seal(home=str(escaped))
        self.fails_before_copy('Destination must be below this project .boom')
        self.assertFalse(escaped.exists())

    def test_output_outside_project_artifacts_is_rejected(self):
        escaped = API.ROOT / 'tests' / ('must-not-exist-' + self.f.root.name)
        with self.assertRaisesRegex(ValueError, 'Destination must be below this project .boom'):
            API.prepare(self.f.build_ref, self.f.ver_ref, escaped)
        self.targets_absent()
        self.assertFalse(escaped.exists())

    def test_junction_escape_in_runtime_lib_is_rejected(self):
        link = self.f.home / 'lib'
        self.assertTrue(link.resolve().is_relative_to(self.f.root.resolve()))
        shutil.rmtree(link)
        if os.name == 'nt':
            result = subprocess.run(['cmd', '/d', '/c', 'mklink', '/J', str(link), str(API.ROOT / 'src')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.f.junctions.append(link)
        else:
            link.symlink_to(API.ROOT / 'src', target_is_directory=True)
            self.addCleanup(lambda: link.unlink(missing_ok=True))
        with self.assertRaisesRegex(ValueError, 'Symlink or junction'):
            self.f.prepare()
        self.assertFalse(self.f.output().exists())

    def test_owner_utf16_modules_key_mismatch_is_rejected(self):
        self.f.seal(model_updates=dict(exact_modules_UTF16=[1, 2, 3]))
        self.fails_before_copy('exact modules key/UTF16 differs')

    def test_missing_source_resource_rejects_before_creating_any_resource(self):
        (self.f.jdk / API.RESOURCES[1]).unlink()
        self.fails_before_copy('tzmappings')

    def test_source_resource_change_during_copy_has_no_success_or_published_targets(self):
        original = API.shutil.copyfileobj
        changed = False
        def change(source, target, length):
            nonlocal changed
            original(source, target, length)
            if not changed:
                changed = True
                (self.f.jdk / API.RESOURCES[0]).write_bytes(b'changed source resource during preparation')
        with mock.patch.object(API.shutil, 'copyfileobj', side_effect=change):
            with self.assertRaisesRegex(ValueError, 'Artifact digest changed'):
                self.f.prepare()
        self.targets_absent()
        self.assertFalse((self.f.output() / 'receipt.json').exists())
        self.assertFalse(json.loads((self.f.output() / 'first-failure.json').read_bytes())['verified'])
        self.assertEqual(list((self.f.home / 'lib').glob('.boom-jdk-resource-*.tmp')), [])

    def test_current_build_change_during_copy_stops_before_publication(self):
        original = API.shutil.copyfileobj
        def change(source, target, length):
            original(source, target, length)
            Path(self.f.build_ref['path']).write_bytes(b'changed current build acceptance')
        with mock.patch.object(API.shutil, 'copyfileobj', side_effect=change):
            with self.assertRaisesRegex(ValueError, 'Artifact digest changed'):
                self.f.prepare()
        self.targets_absent()
        self.assertFalse((self.f.output() / 'receipt.json').exists())

    def test_interrupted_copy_does_not_expose_partial_resource(self):
        def interrupt(source, target, length):
            target.write(source.read(3))
            raise OSError('fixture interrupted copy')
        with mock.patch.object(API.shutil, 'copyfileobj', side_effect=interrupt):
            with self.assertRaisesRegex(OSError, 'fixture interrupted copy'):
                self.f.prepare()
        self.targets_absent()
        self.assertFalse((self.f.output() / 'receipt.json').exists())
        self.assertEqual(list((self.f.home / 'lib').glob('.boom-jdk-resource-*.tmp')), [])

    def test_concurrent_different_target_is_preserved_without_overwrite(self):
        original = API.os.link
        def race(source, target, *args, **kwargs):
            if Path(target) == self.f.home / API.RESOURCES[0]:
                Path(target).write_bytes(b'concurrent writer content')
            return original(source, target, *args, **kwargs)
        with mock.patch.object(API.os, 'link', side_effect=race):
            with self.assertRaisesRegex(ValueError, 'Concurrent different runtime resource'):
                self.f.prepare()
        self.assertEqual((self.f.home / API.RESOURCES[0]).read_bytes(), b'concurrent writer content')
        self.assertFalse((self.f.home / API.RESOURCES[1]).exists())
        self.assertFalse((self.f.output() / 'receipt.json').exists())

    def test_concurrent_identical_target_is_verified_and_reused(self):
        original = API.os.link
        def race(source, target, *args, **kwargs):
            if Path(target) == self.f.home / API.RESOURCES[0]:
                Path(target).write_bytes(self.f.data[API.RESOURCES[0]])
            return original(source, target, *args, **kwargs)
        with mock.patch.object(API.os, 'link', side_effect=race):
            result = self.f.prepare()
        self.assertEqual(result['created_resources'], [API.RESOURCES[1]])
        self.assertEqual(result['reused_resources'], [API.RESOURCES[0]])

    def test_existing_resource_changed_while_other_resource_publishes_cannot_get_success(self):
        existing = self.f.home / API.RESOURCES[1]
        existing.write_bytes(self.f.data[API.RESOURCES[1]])
        original = API.os.link
        def race(source, target, *args, **kwargs):
            if Path(target) == self.f.home / API.RESOURCES[0]:
                existing.write_bytes(b'existing target changed during other publication')
            return original(source, target, *args, **kwargs)
        with mock.patch.object(API.os, 'link', side_effect=race):
            with self.assertRaisesRegex(ValueError, 'Runtime resource differs from original bytes'):
                self.f.prepare()
        self.assertEqual(existing.read_bytes(), b'existing target changed during other publication')
        self.assertFalse((self.f.output() / 'receipt.json').exists())
        self.assertEqual((self.f.home / API.RESOURCES[0]).read_bytes(), self.f.data[API.RESOURCES[0]])

    def test_second_publication_failure_keeps_first_complete_and_retry_reuses_it(self):
        original = API.os.link
        def fail_second(source, target, *args, **kwargs):
            if Path(target) == self.f.home / API.RESOURCES[1]:
                raise OSError('fixture second publication failed')
            return original(source, target, *args, **kwargs)
        with mock.patch.object(API.os, 'link', side_effect=fail_second):
            with self.assertRaisesRegex(OSError, 'fixture second publication failed'):
                self.f.prepare()
        self.assertEqual((self.f.home / API.RESOURCES[0]).read_bytes(), self.f.data[API.RESOURCES[0]])
        self.assertFalse((self.f.home / API.RESOURCES[1]).exists())
        self.assertFalse((self.f.output() / 'receipt.json').exists())
        self.assertEqual(list((self.f.home / 'lib').glob('.boom-jdk-resource-*.tmp')), [])
        result = self.f.prepare('receipt-retry')
        self.assertEqual(result['reused_resources'], [API.RESOURCES[0]])
        self.assertEqual(result['created_resources'], [API.RESOURCES[1]])

    def test_inspect_is_read_only_even_when_both_resources_are_missing(self):
        plan = API.inspect(self.f.build_ref, self.f.ver_ref, self.f.output())
        self.assertEqual(plan['status'], 'ready_to_prepare')
        self.assertEqual([row['resource'] for row in plan['resources']], list(API.RESOURCES))
        self.targets_absent()
        self.assertFalse(self.f.output().exists())

    def test_cli_uses_explicit_accepted_refs_and_hidden_process_for_fixture_only(self):
        command = [sys.executable, '-B', '-I', str(TOOL),
            '--build', self.f.build_ref['path'], '--build-sha256', self.f.build_ref['digest']['sha256'],
            '--main-owner-verification', self.f.ver_ref['path'],
            '--main-owner-verification-sha256', self.f.ver_ref['digest']['sha256'], '--output', str(self.f.output())]
        result = subprocess.run(command, cwd=API.ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        summary = json.loads(result.stdout)
        self.assertEqual(summary['receipt'], API.artifact(self.f.output() / 'receipt.json'))
        self.assertEqual(summary['created'], list(API.RESOURCES))
        CLI_OBSERVATIONS.append(dict(CreateNoWindow=os.name == 'nt', returncode=result.returncode,
            scope='isolated_fixture_only', created=summary['created']))


class RecordedResult(unittest.TextTestResult):
    observations = []
    def addSuccess(self, test):
        super().addSuccess(test)
        self.observations.append(dict(test=test.id(), outcome='passed'))
    def addFailure(self, test, error):
        super().addFailure(test, error)
        self.observations.append(dict(test=test.id(), outcome='failed'))
    def addError(self, test, error):
        super().addError(test, error)
        self.observations.append(dict(test=test.id(), outcome='error'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=ROOT / '.boom/jdk-runtime-resource-tests-a.json')
    args = parser.parse_args()
    target = API.destination(args.receipt)
    if not target.is_relative_to(ROOT / '.boom') or target.exists():
        raise ValueError('Fresh project-artifact test receipt required')
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Resources)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, resultclass=RecordedResult).run(suite)
    receipt = dict(schema=1, verified=result.wasSuccessful(), scope='isolated_real_file_and_CLI_fixtures_only',
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
        tools=[API.artifact(TOOL), API.artifact(Path(__file__))],
        test_results=result.observations, CLI_observations=CLI_OBSERVATIONS,
        fixture_root=str(FIXTURES), fixture_directories_remaining=list(path.name for path in FIXTURES.iterdir()),
        real_game_runtime_or_JVM_executed=False, real_runtime_home_used_as_copy_target=False)
    with target.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(receipt, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print(json.dumps(dict(test_receipt=API.artifact(target), verified=receipt['verified'], tests_run=result.testsRun)))
    sys.exit(0 if result.wasSuccessful() else 1)
